//! The cursor the service holds, beside the app's own position (Dispatch spec 8.3, 12.4).

use std::sync::Arc;

use super::*;
use crate::app::{AppEvent, HeldCursor};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;

/// `app` restored from `backup` into a store of its own, its newest identity.json
/// confirmed.
async fn restored(w: &World, backup: &crate::app::AppBackup) -> App {
    restored_into(w, Arc::new(MemoryStore::new()), backup).await
}

/// `app` restored from `backup` into `store`, its newest identity.json confirmed.
async fn restored_into(
    w: &World,
    store: Arc<dyn StateStore>,
    backup: &crate::app::AppBackup,
) -> App {
    let mut app = App::restore(w.env_on(store), w.protocol.clone(), World::config(), backup)
        .await
        .unwrap();
    // The newest identity.json, confirmed after the restore, as the host does before any
    // attempt: only then does a page settle the verdict.
    app.refresh_identity().await.unwrap();
    app
}

/// `app` reads its feed and is backed up with the move of its cursor still deferred, so the
/// service holds the cursor behind the backup's position. What it passed last, another app's
/// registration, applies nothing, so no batch of its own carried the move.
async fn backup_ahead_of_the_service(w: &World, app: &mut App) -> crate::app::AppBackup {
    let me = app.app_id();
    w.other_app("phone", &[]);
    app.receive_known(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    assert!(w.dispatch.app(&me).cursor < backup.cursor.seq);
    backup
}

/// An app restored that passed an item after its backup before its newest identity.json was
/// confirmed, so its cursor is past the backup's position and the verdict still open.
async fn restored_past_the_backup(w: &World) -> App {
    let mut app = w.join("wallet").await;
    let backup = backup_ahead_of_the_service(w, &mut app).await;
    w.other_app("tablet", &[]);
    drop(app);
    let mut restored = restored_on(w, &Router::of(w), &backup).await;
    restored.receive_known(None).await.unwrap();
    assert!(restored.cursor().seq > backup.cursor.seq);
    assert_eq!(restored.restore_held_cursor(), None);
    restored
}

/// Write the item `name` of the sample collection.
async fn put_item(app: &mut App, name: &str) {
    let target = crate::app::RecordTarget::new(super::shared_flows::items(), name.as_bytes());
    app.put_record(&target, &super::shared_flows::value(&["a"]), vec![])
        .await
        .unwrap();
}

fn ahead_told(events: &[AppEvent]) -> Option<(u64, u64)> {
    events.iter().find_map(|event| match event {
        AppEvent::HeldCursorAhead { held, position } => Some((*held, *position)),
        _ => None,
    })
}

#[tokio::test]
async fn test_held_cursor_read_at_the_apps_position_is_clean() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "one");
    let report = app.receive(None).await.unwrap();
    assert_eq!(report.held_cursor, Some(HeldCursor::Clean));
    assert_eq!(ahead_told(&report.events), None);
}

#[tokio::test]
async fn test_held_cursor_ahead_is_told_once_for_each_higher_report() {
    // Dispatch spec 8.3: ahead at a read other than a restore's, for an app whose devices
    // don't share its cursor: the app's state went back, or a copy of it reads first.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    let position = app.cursor().seq;
    w.dispatch.set_held_cursor(&me, position + 5);
    let report = app.receive(None).await.unwrap();
    assert_eq!(
        report.held_cursor,
        Some(HeldCursor::Ahead {
            held: position + 5,
            position
        })
    );
    assert_eq!(ahead_told(&report.events), Some((position + 5, position)));
    // The same report again isn't told again; the read still says so.
    let report = app.receive(None).await.unwrap();
    assert!(matches!(report.held_cursor, Some(HeldCursor::Ahead { .. })));
    assert_eq!(ahead_told(&report.events), None);
    w.dispatch.set_held_cursor(&me, position + 9);
    let report = app.receive(None).await.unwrap();
    assert_eq!(ahead_told(&report.events), Some((position + 9, position)));
    assert!(app.alarm().is_none());
}

#[tokio::test]
async fn test_held_cursor_ahead_of_an_app_sharing_its_cursor_is_unknown() {
    // Dispatch spec 8.3: another device's move is ordinary for an app whose devices share
    // its cursor.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.set_multi_device(true).await.unwrap();
    app.receive(None).await.unwrap();
    let position = app.cursor().seq;
    w.dispatch.set_held_cursor(&me, position + 5);
    let report = app.receive(None).await.unwrap();
    assert_eq!(report.held_cursor, Some(HeldCursor::Unknown));
    assert_eq!(ahead_told(&report.events), None);
}

#[tokio::test]
async fn test_held_cursor_restore_with_nothing_passed_since_is_clean() {
    // Dispatch spec 12.4 "The held cursor": the backup's position, the first page from the
    // current service read before any move, the restored key current.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "one");
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    w.note(me, "two");
    let mut restored = restored(&w, &backup).await;
    assert_eq!(restored.restore_held_cursor(), None);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_held_cursor_restore_after_progress_since_the_backup_is_ahead() {
    // The device read on past the backup and moved its cursor: entries after the backup's
    // position were passed, and the restore says so.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let position = backup.cursor.seq;
    w.note(me, "two");
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let held = w.dispatch.app(&me).cursor;
    assert!(held > position);
    let mut restored = restored(&w, &backup).await;
    let report = restored.receive(None).await.unwrap();
    assert_eq!(
        restored.restore_held_cursor(),
        Some(HeldCursor::Ahead { held, position })
    );
    // At a restore the host knows: no alert. The gap goes to the protocol as a missed item.
    assert_eq!(ahead_told(&report.events), None);
    let missed = w.protocol.missed.lock().unwrap().clone();
    assert!(
        missed.iter().any(|m| m.seq == held && m.entries == 0),
        "{missed:?}"
    );
}

#[tokio::test]
async fn test_held_cursor_restore_waits_for_the_current_document() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut app = restored(&w, &backup).await;
    let newer = w.next_doc(|_| {});
    app.take_own_copy(newer.clone()).await.unwrap();
    w.homeserver.remove(
        w.alice.public(),
        pubky_dispatch_core::records::IDENTITY_PATH,
    );
    assert!(app.identity_confirmed_at().is_none());
    app.receive(None).await.unwrap();
    assert_eq!(app.restore_held_cursor(), None);
    w.homeserver.publish(&newer).unwrap();
    app.refresh_identity().await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(app.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_held_cursor_restore_moving_its_cursor_before_a_page_is_clean() {
    // Dispatch spec 12.4 condition 1: a move to the backup's position changes nothing the
    // page reports, since the service's cursor only moves forward.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = backup_ahead_of_the_service(&w, &mut app).await;
    let mut restored = restored(&w, &backup).await;
    restored.flush_cursor().await.unwrap();
    assert_eq!(w.dispatch.app(&me).cursor, backup.cursor.seq);
    assert_eq!(restored.restore_held_cursor(), None);
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_held_cursor_restore_moving_past_the_backup_before_its_verdict_is_unknown() {
    // Dispatch spec 12.4 condition 1: a move past the backup's position hides whether an
    // earlier instance went as far.
    let w = World::new();
    let mut restored = restored_past_the_backup(&w).await;
    restored.flush_cursor().await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Unknown));
    restored.refresh_identity().await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Unknown));
}

#[tokio::test]
async fn test_held_cursor_restore_with_a_slow_listing_is_clean() {
    // A read that ends within its listing reads no page, and its end sends the restored
    // cursor's move once that was deferred long enough (Dispatch spec 8.2).
    let w = World::new();
    w.protocol
        .collections
        .lock()
        .unwrap()
        .push(super::shared_flows::items());
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    for n in 0..2 * crate::app::LISTING_PAGES_PER_READ {
        put_item(&mut app, &format!("n{n}")).await;
    }
    let backup = backup_ahead_of_the_service(&w, &mut app).await;
    drop(app);
    w.dispatch.lock().max_page_bytes = 1;
    let mut restored = restored(&w, &backup).await;
    let pages = w.dispatch.lock().feed_reads;
    w.clock.advance_ms(3_000);
    let report = restored.receive(None).await.unwrap();
    assert!(report.more, "{report:?}");
    assert_eq!(w.dispatch.lock().feed_reads, pages, "no page read yet");
    assert_eq!(w.dispatch.app(&me).cursor, backup.cursor.seq);
    assert_eq!(restored.restore_held_cursor(), None);
    for _ in 0..3 {
        w.clock.advance_ms(3_000);
        restored.receive(None).await.unwrap();
    }
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_held_cursor_restore_moving_before_a_page_still_tells_a_copy_ahead() {
    // The device the backup came from reads on past it: whether it moves the cursor before
    // the restored app's own move or after it, the page reports it.
    for copy_first in [true, false] {
        let w = World::new();
        let mut copy = w.join("wallet").await;
        let me = copy.app_id();
        let backup = backup_ahead_of_the_service(&w, &mut copy).await;
        let position = backup.cursor.seq;
        w.other_app("tablet", &[]);
        copy.receive(None).await.unwrap();
        let mut restored = restored(&w, &backup).await;
        if copy_first {
            copy.flush_cursor().await.unwrap();
            restored.flush_cursor().await.unwrap();
        } else {
            restored.flush_cursor().await.unwrap();
            copy.flush_cursor().await.unwrap();
        }
        let held = w.dispatch.app(&me).cursor;
        assert!(held > position, "copy first: {copy_first}");
        assert_eq!(restored.restore_held_cursor(), None);
        restored.receive(None).await.unwrap();
        assert_eq!(
            restored.restore_held_cursor(),
            Some(HeldCursor::Ahead { held, position }),
            "copy first: {copy_first}"
        );
    }
}

#[tokio::test]
async fn test_held_cursor_restore_move_of_an_ended_sequence_is_unknown() {
    // Dispatch spec 8.3, 12.4 condition 1: positions compare only within the current
    // sequence, so a move or a backup from before a provider loss settles nothing.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    let seq = backup.cursor.seq;
    declare_loss(&w, &router);
    for (backed_up, moved, verdict) in [
        (1, 1, Some(HeldCursor::Unknown)),
        (1, 2, Some(HeldCursor::Unknown)),
        (2, 1, Some(HeldCursor::Unknown)),
        (2, 2, None),
    ] {
        let mut restored = restored_on(&w, &router, &backup).await;
        restored.refresh_identity().await.unwrap();
        assert_eq!(restored.own_identity().body().recovery_from, Some(1));
        let check = restored.state.restore_cursor.as_mut().unwrap();
        check.generation = backed_up;
        let batch = crate::client::Batch::cursor_only(pubky_dispatch_core::ops::Position {
            generation: moved,
            seq,
        });
        restored.note_cursor_sent(&batch).await.unwrap();
        let check = restored.state.restore_cursor.unwrap();
        assert_eq!(check.verdict, verdict, "backup {backed_up}, move {moved}");
    }
}

#[tokio::test]
async fn test_held_cursor_restore_of_a_rotation_under_way_is_clean() {
    // Dispatch spec 12.4 condition 6: the backup holds the key whose registration wasn't
    // answered beside the one before it, so it holds the current key whether or not the
    // service took the registration.
    for applied in [true, false] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let me = app.app_id();
        app.receive_known(None).await.unwrap();
        w.dispatch.fail_next(if applied {
            Fault::LoseAnswer { path: "ops".into() }
        } else {
            Fault::Unreachable {
                path: "ops".into(),
                after: 0,
            }
        });
        assert!(app.rotate().await.is_err());
        assert!(w.dispatch.lock().faults.is_empty());
        let backup = app.backup().await.unwrap();
        drop(app);
        let (note, _) = w.note(me, "after the backup");
        let mut restored = restored(&w, &backup).await;
        let report = restored.receive_known(None).await.unwrap();
        assert_eq!(
            restored.restore_held_cursor(),
            Some(HeldCursor::Clean),
            "applied: {applied}"
        );
        // Sealed to the key the service holds, and opened.
        assert!(
            report.events.iter().any(
                |event| matches!(event, AppEvent::MessageReceived { seq, .. } if *seq == note)
            ),
            "applied: {applied}, {:?}",
            report.events
        );
    }
}

#[tokio::test]
async fn test_held_cursor_restore_after_a_rotation_since_the_backup_is_unknown() {
    // Dispatch spec 12.4 condition 6: entries after the position may be sealed to a key the
    // restored app lacks.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    assert!(app.rotate().await.unwrap());
    let mut restored = restored(&w, &backup).await;
    restored.receive(None).await.ok();
    restored.receive(None).await.ok();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Unknown));
}

#[tokio::test]
async fn test_held_cursor_later_ahead_ends_a_clean_restore() {
    // Dispatch spec 12.4 condition 7: an app whose devices don't share its cursor goes on
    // comparing, and a later report ahead ends the clean verdict.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut restored = restored(&w, &backup).await;
    let me = restored.app_id();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
    let position = restored.cursor().seq;
    w.dispatch.set_held_cursor(&me, position + 3);
    restored.receive(None).await.unwrap();
    assert!(matches!(
        restored.restore_held_cursor(),
        Some(HeldCursor::Ahead { .. })
    ));
}

// -------------------------------------------------------------------------------------
// Further cases: a restore against the conditions of Dispatch spec 12.4 "The held cursor".

use super::moves::{self, Router};

/// `backup` restored into a store of its own, reached through `router`.
async fn restored_on(w: &World, router: &Router, backup: &crate::app::AppBackup) -> App {
    App::restore(
        router.env(w, Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        backup,
    )
    .await
    .unwrap()
}

/// A provider loss of generation 1, declared at a new service at `NEXT`; the old service
/// still answers.
pub(super) fn declare_loss(w: &World, router: &Router) -> Arc<ScriptedDispatch> {
    let n_key = moves::next_key();
    let next = ScriptedDispatch::recovering(&w.alice, n_key.to_bytes(), Arc::clone(&w.clock), 2, 1)
        .unwrap();
    router.add(moves::NEXT, &next);
    moves::publish_at(
        w,
        &next,
        Inbox::new(moves::NEXT, n_key.verifying_key().to_bytes()),
        2,
        Some(1),
    );
    next
}

#[tokio::test]
async fn test_held_cursor_restore_from_a_sequence_a_loss_ended_is_unknown() {
    // Dispatch spec 12.4 condition 2: no provider loss at or after the backup's generation.
    // The loss is declared after the backup; the old service still answers, and the
    // restored app holds the backup's identity.json, which names it.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    declare_loss(&w, &router);
    let mut restored = restored_on(&w, &router, &backup).await;
    restored.receive(None).await.unwrap();
    let first = restored.restore_held_cursor();
    // The host then reads the newest identity.json, as before any attempt, and the app
    // follows the loss.
    restored.refresh_identity().await.unwrap();
    for _ in 0..3 {
        let _ = restored.receive(None).await;
    }
    assert_eq!(restored.own_identity().body().recovery_from, Some(1));
    let after = restored.restore_held_cursor();
    // Once the loss is followed, the verdict no longer reads clean.
    assert_ne!(
        after,
        Some(HeldCursor::Clean),
        "first {first:?}, after {after:?}"
    );
}

#[tokio::test]
async fn test_held_cursor_restore_before_following_the_newest_identity_isnt_clean() {
    // Dispatch spec 12.4 condition 1: the first page from the current service, once the app
    // has followed the newest identity.json. The restored app reads the old service, which
    // still answers, before it has read the Homeserver's newer document.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    declare_loss(&w, &router);
    let mut restored = restored_on(&w, &router, &backup).await;
    restored.receive(None).await.unwrap();
    assert_ne!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_held_cursor_clean_restore_followed_by_a_loss_reads_unknown() {
    // A restore found clean, then a provider loss of the backup's generation: the
    // backup's position no longer compares, and the loss's reconcile mode follows.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut restored = restored_on(&w, &router, &backup).await;
    restored.refresh_identity().await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
    restored.end_reconcile_all().await.unwrap();
    declare_loss(&w, &router);
    w.dispatch.lock().not_hosted_unpinned = true;
    restored.refresh_identity().await.unwrap();
    for _ in 0..3 {
        let _ = restored.receive(None).await;
    }
    assert!(restored.reconcile_mode());
    assert_ne!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

/// A cooperative move to `NEXT`, followed by `app`, which then reads a note there and
/// moves its cursor past `position`.
async fn move_and_read_on(w: &World, router: &Router, app: &mut App, position: u64) {
    let me = app.app_id();
    let n_key = moves::next_key();
    let freeze = moves::freeze_for(w, &n_key, 2);
    w.dispatch.freeze(&freeze).unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(moves::NEXT, &next);
    let _ = app.receive_known(None).await;
    moves::publish_at(
        w,
        &next,
        Inbox::new(moves::NEXT, n_key.verifying_key().to_bytes()),
        2,
        None,
    );
    let _ = app.receive_known(None).await;
    assert_eq!(app.cursor().generation, 2);
    moves::note_at(w, &next, me, "at the next service");
    app.receive_known(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert!(next.app(&me).cursor > position);
}

#[tokio::test]
async fn test_held_cursor_restore_judged_at_a_frozen_service_waits_for_the_next() {
    // Dispatch spec 12.4 condition 1: the first page from the current service, once the app
    // has followed the newest identity.json. A frozen service isn't it.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    move_and_read_on(&w, &router, &mut app, backup.cursor.seq).await;
    let mut restored = restored_on(&w, &router, &backup).await;
    let _ = restored.receive(None).await;
    // After the first read, which met the frozen service's page.
    assert_ne!(
        restored.restore_held_cursor(),
        Some(HeldCursor::Clean),
        "cursor {:?}",
        restored.cursor()
    );
}

#[tokio::test]
async fn test_held_cursor_restore_of_a_shared_cursor_judged_at_a_frozen_service_isnt_clean() {
    // As above, for an app whose devices share its cursor: ahead at the current service
    // is unknown, never clean.
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    app.set_multi_device(true).await.unwrap();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    move_and_read_on(&w, &router, &mut app, backup.cursor.seq).await;
    let mut restored = restored_on(&w, &router, &backup).await;
    restored.refresh_identity().await.unwrap();
    for _ in 0..4 {
        let _ = restored.receive(None).await;
    }
    assert_eq!(restored.cursor().generation, 2);
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Unknown));
}

#[tokio::test]
async fn test_held_cursor_restore_writing_before_a_page_is_clean() {
    // Dispatch spec 12.4 condition 1: a batch of operations carries the restored, deferred
    // cursor move, to the backup's position. One kept unsent goes before the page of the
    // next read, its move with it.
    for kept in [false, true] {
        let w = World::new();
        w.protocol
            .collections
            .lock()
            .unwrap()
            .push(super::shared_flows::items());
        let mut app = w.join("wallet").await;
        let me = app.app_id();
        let backup = backup_ahead_of_the_service(&w, &mut app).await;
        let position = backup.cursor.seq;
        let mut restored = restored(&w, &backup).await;
        if kept {
            w.dispatch.fail_next(Fault::Unreachable {
                path: "ops".into(),
                after: 0,
            });
            let target = crate::app::RecordTarget::new(super::shared_flows::items(), b"key");
            let error = restored
                .put_record(&target, &super::shared_flows::value(&["a"]), vec![])
                .await
                .unwrap_err();
            assert!(error.kept_batch().is_some(), "{error:?}");
            assert!(w.dispatch.app(&me).cursor < position);
        } else {
            put_item(&mut restored, "key").await;
            assert_eq!(w.dispatch.app(&me).cursor, position);
        }
        assert_eq!(restored.restore_held_cursor(), None, "kept: {kept}");
        restored.receive(None).await.unwrap();
        assert!(restored.kept_batches().await.unwrap().is_empty());
        assert_eq!(
            restored.restore_held_cursor(),
            Some(HeldCursor::Clean),
            "kept: {kept}"
        );
    }
}

#[tokio::test]
async fn test_held_cursor_restore_writing_past_the_backup_before_its_verdict_is_unknown() {
    // Dispatch spec 12.4 condition 1: the write carries the move past the item read.
    let w = World::new();
    w.protocol
        .collections
        .lock()
        .unwrap()
        .push(super::shared_flows::items());
    let mut restored = restored_past_the_backup(&w).await;
    put_item(&mut restored, "key").await;
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Unknown));
    restored.refresh_identity().await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Unknown));
}

#[tokio::test]
async fn test_held_cursor_restore_verdict_survives_a_load() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.refresh_identity().await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
    drop(restored);
    let mut loaded = App::load(
        w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert_eq!(loaded.restore_held_cursor(), Some(HeldCursor::Clean));
    // A later report ahead, after the load, still ends it.
    let position = loaded.cursor().seq;
    w.dispatch.set_held_cursor(&me, position + 2);
    let report = loaded.receive(None).await.unwrap();
    assert!(matches!(
        loaded.restore_held_cursor(),
        Some(HeldCursor::Ahead { .. })
    ));
    assert_eq!(ahead_told(&report.events), Some((position + 2, position)));
}

/// A backup, and a note after it whose effect moves the cursor. With `ahead`, the app the
/// backup came from passed an earlier note after the backup and moved its cursor past it.
/// Returns the backup and the verdict of a restore from it.
async fn backup_before_an_effect(w: &World, ahead: bool) -> (crate::app::AppBackup, HeldCursor) {
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive_known(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut verdict = HeldCursor::Clean;
    if ahead {
        w.note(me, "passed since");
        app.receive_known(None).await.unwrap();
        app.flush_cursor().await.unwrap();
        let position = backup.cursor.seq;
        let held = w.dispatch.app(&me).cursor;
        assert!(held > position);
        verdict = HeldCursor::Ahead { held, position };
    }
    w.note(me, "new");
    (backup, verdict)
}

/// The app as `store` holds it.
async fn load_on(w: &World, store: Arc<dyn StateStore>) -> Result<App, crate::app::AppError> {
    App::load(
        w.env_on(store),
        w.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
}

#[tokio::test]
async fn test_held_cursor_restore_verdict_of_a_page_with_an_effect_survives_a_load() {
    // Dispatch spec 12.4 "The held cursor": the page settles the verdict before its items
    // are handled, so the move an item's effect carries comes after it.
    for ahead in [false, true] {
        let w = World::new();
        let (backup, verdict) = backup_before_an_effect(&w, ahead).await;
        let store = Arc::new(MemoryStore::new());
        let effects = w.effects();
        let mut restored = restored_into(&w, Arc::clone(&store) as _, &backup).await;
        restored.receive_known(None).await.unwrap();
        assert!(w.effects() > effects, "ahead: {ahead}");
        assert_eq!(restored.restore_held_cursor(), Some(verdict));
        drop(restored);
        let mut loaded = load_on(&w, Arc::clone(&store) as _).await.unwrap();
        assert_eq!(loaded.restore_held_cursor(), Some(verdict));
        loaded.receive_known(None).await.unwrap();
        assert_eq!(loaded.restore_held_cursor(), Some(verdict));
    }
}

#[tokio::test]
async fn test_held_cursor_restore_verdict_survives_an_effect_whose_answer_is_lost() {
    // The read stops on the item whose effect was sent, and the next one goes on from it.
    for reload in [false, true] {
        let w = World::new();
        let (backup, verdict) = backup_before_an_effect(&w, false).await;
        let store = Arc::new(MemoryStore::new());
        let mut restored = restored_into(&w, Arc::clone(&store) as _, &backup).await;
        // The first batch registers the restore's own key, the second is the effect's.
        w.dispatch.fail_next(Fault::LoseAnswerAfter {
            path: "ops".into(),
            after: 1,
        });
        let effects = w.effects();
        assert!(restored.receive_known(None).await.is_err());
        assert!(w.effects() > effects, "reload: {reload}");
        assert_eq!(restored.restore_held_cursor(), Some(verdict));
        if reload {
            drop(restored);
            restored = load_on(&w, Arc::clone(&store) as _).await.unwrap();
        }
        restored.receive_known(None).await.unwrap();
        assert_eq!(
            restored.restore_held_cursor(),
            Some(verdict),
            "reload: {reload}"
        );
    }
}

#[tokio::test]
async fn test_held_cursor_restore_stopped_at_each_commit_of_its_first_page_keeps_its_verdict() {
    // A stop anywhere in the read that settles the verdict, between the page and its first
    // item included, tells the same once the app is loaded and reads on.
    for ahead in [false, true] {
        let mut stops = 0;
        for n in 1.. {
            let w = World::new();
            let (backup, verdict) = backup_before_an_effect(&w, ahead).await;
            let store = Arc::new(MemoryStore::new());
            drop(restored_into(&w, Arc::clone(&store) as _, &backup).await);
            let fault = Arc::new(FaultStore::new(
                Arc::clone(&store) as Arc<dyn StateStore>,
                StoreFault::StopAfter(n),
            ));
            let read = async {
                let mut app = load_on(&w, Arc::clone(&fault) as _).await?;
                app.refresh_identity().await?;
                app.receive(None).await
            }
            .await;
            let stopped = fault.stopped();
            assert_eq!(read.is_err(), stopped, "ahead: {ahead}, commit {n}");
            let mut loaded = load_on(&w, Arc::clone(&store) as _).await.unwrap();
            loaded.refresh_identity().await.unwrap();
            loaded.receive(None).await.unwrap();
            assert_eq!(
                loaded.restore_held_cursor(),
                Some(verdict),
                "ahead: {ahead}, commit {n}"
            );
            if !stopped {
                break;
            }
            stops += 1;
        }
        assert!(stops > 1, "the read commits {stops} times");
    }
}

#[tokio::test]
async fn test_held_cursor_restore_settles_only_once_its_identity_is_confirmed() {
    // Dispatch spec 12.4 condition 1: until the app confirmed its newest identity.json after
    // the restore, no page settles the verdict, which reads None.
    let w = World::new();
    let mut app = w.join("wallet").await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    let backup = app.backup().await.unwrap();
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), None);
    restored.refresh_identity().await.unwrap();
    restored.receive(None).await.unwrap();
    assert_eq!(restored.restore_held_cursor(), Some(HeldCursor::Clean));
}

#[tokio::test]
async fn test_held_cursor_restore_settled_late_still_moves_the_cursor_after_a_stop() {
    // Dispatch spec 12.4: a restore moves its cursor at the end of the read that settles its
    // check. The feed was read to its end before the newest identity.json was confirmed, so
    // the later read has the check alone to settle, and a stop at any of its commits still
    // leaves the move owed at once.
    let mut stops = 0;
    for n in 1.. {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let me = app.app_id();
        app.receive(None).await.unwrap();
        app.flush_cursor().await.unwrap();
        let backup = app.backup().await.unwrap();
        drop(app);
        let store = Arc::new(MemoryStore::new());
        let mut restored = App::restore(
            w.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
            w.protocol.clone(),
            World::config(),
            &backup,
        )
        .await
        .unwrap();
        restored.receive(None).await.unwrap();
        assert_eq!(restored.restore_held_cursor(), None);
        let read_to = restored.cursor().seq;
        assert!(w.dispatch.app(&me).cursor < read_to, "nothing moved yet");
        drop(restored);
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&store) as Arc<dyn StateStore>,
            StoreFault::StopAfter(n),
        ));
        let read = async {
            let mut app = load_on(&w, Arc::clone(&fault) as _).await?;
            app.refresh_identity().await?;
            app.receive(None).await
        }
        .await;
        let stopped = fault.stopped();
        assert_eq!(read.is_err(), stopped, "commit {n}");
        let mut loaded = load_on(&w, Arc::clone(&store) as _).await.unwrap();
        loaded.refresh_identity().await.unwrap();
        loaded.receive(None).await.unwrap();
        assert_eq!(
            loaded.restore_held_cursor(),
            Some(HeldCursor::Clean),
            "commit {n}"
        );
        assert!(w.dispatch.app(&me).cursor >= read_to, "commit {n}");
        if !stopped {
            break;
        }
        stops += 1;
    }
    assert!(stops > 1, "the read commits {stops} times");
}

#[tokio::test]
async fn test_held_cursor_ahead_hands_the_gap_to_the_protocol_once() {
    // Dispatch spec 8.3 "Ahead": the gap is handled as a `missed` item, from the cursor's
    // time less the clock tolerance, with no end; once for each higher report, across a
    // load, and a listing is owed.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.note(me, "one");
    app.receive(None).await.unwrap();
    let position = app.cursor().seq;
    let gaps = || -> Vec<MissedEntries> {
        w.protocol
            .missed
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.entries == 0)
            .cloned()
            .collect()
    };
    w.dispatch.set_held_cursor(&me, position + 4);
    app.receive(None).await.unwrap();
    let handed = gaps();
    assert_eq!(handed.len(), 1, "{handed:?}");
    assert_eq!(handed[0].seq, position + 4);
    assert_eq!(handed[0].accepted_until_ms, u64::MAX);
    assert_eq!(
        handed[0].accepted_from_ms,
        app.state
            .cursor
            .time_ms
            .saturating_sub(pubky_dispatch_core::records::CLOCK_TOLERANCE_MS)
    );
    let mut app = w.load(me).await;
    app.receive(None).await.unwrap();
    assert_eq!(gaps().len(), 1);
    w.dispatch.set_held_cursor(&me, position + 6);
    app.receive(None).await.unwrap();
    assert_eq!(gaps().len(), 2);
}

#[tokio::test]
async fn test_held_cursor_gap_is_handed_once_across_a_key_change() {
    // A key change in place continues the sequence: the same gap ahead, shown again by the
    // service at the next generation, isn't handed again.
    use super::moves::{self, Router};
    let w = World::new();
    let router = Router::of(&w);
    let mut app = moves::join(&w, &router).await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    let position = app.cursor().seq;
    let gaps = || -> usize {
        w.protocol
            .missed
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.entries == 0)
            .count()
    };
    w.dispatch.set_held_cursor(&me, position + 4);
    app.receive(None).await.unwrap();
    assert_eq!(gaps(), 1);
    let pending = ed25519_dalek::SigningKey::from_bytes(&seed("service/alice/pending"));
    let changed = w.dispatch.import_into(pending.to_bytes());
    router.add(crate::testing::DISPATCH_ORIGIN, &changed);
    moves::publish_at(
        &w,
        &changed,
        Inbox::new(
            crate::testing::DISPATCH_ORIGIN,
            pending.verifying_key().to_bytes(),
        ),
        2,
        None,
    );
    for _ in 0..2 {
        app.receive(None).await.unwrap();
    }
    assert_eq!(app.cursor().generation, 2);
    assert_eq!(changed.app(&me).cursor, position + 4);
    assert_eq!(gaps(), 1);
}

#[tokio::test]
async fn test_held_cursor_gap_whose_call_fails_holds_the_page() {
    // Dispatch spec 8.3: the gap ahead goes to the protocol before anything after it. Its
    // call failing, it is owed at the compared position, and nothing of the page is handed
    // until the protocol takes it.
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    let position = app.cursor().seq;
    // Another instance passed the first note; the second comes after the gap.
    let (passed, _) = w.note(me, "passed elsewhere");
    let (note, _) = w.note(me, "after the gap");
    assert!(passed > position);
    w.dispatch.set_held_cursor(&me, passed);
    *w.protocol.failing.lock().unwrap() = 1;
    let held = app.receive(None).await.unwrap();
    assert!(held.stopped);
    let received = || -> Vec<u64> {
        w.protocol
            .received
            .lock()
            .unwrap()
            .iter()
            .map(|(seq, _, _)| *seq)
            .collect()
    };
    assert!(!received().contains(&note));
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 1);
    for _ in 0..2 {
        app.receive(None).await.unwrap();
    }
    let gaps = w
        .protocol
        .missed
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m.entries == 0)
        .count();
    assert_eq!(gaps, 1);
    assert!(received().contains(&note));
    assert_eq!(app.owed_protocol_calls().await.unwrap(), 0);
}
