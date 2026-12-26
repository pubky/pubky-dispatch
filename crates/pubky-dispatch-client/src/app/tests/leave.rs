//! How a leave ends (Dispatch spec 12.3): [`LeaveReport::Done`] only for an app that left,
//! and [`LeaveReport::EndedHere`] where only the keys on this device went.

use std::sync::Arc;

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{IDENTITY_PATH, RemovedApp};

use super::flows::{received, renew_listed};
use super::held_cursor::declare_loss;
use super::moves::{self, Router};
use super::pause::other_key;
use super::*;
use crate::app::state::key;
use crate::app::{
    AppBackup, AppError, AppEvent, LEAVE_CACHE_MS, LeaveMode, LeaveReport, Refusal, UserConfirmed,
};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;
use crate::transport::MockTransport;

const HOUR: u64 = 3_600_000;

pub(super) fn now() -> LeaveMode {
    LeaveMode::Immediate(UserConfirmed::new())
}

/// `app` holds no keys any more, in its store either, and a repeated leave answers `report`
/// again without a request.
async fn assert_ended(w: &World, mut app: App, report: LeaveReport) {
    let me = app.app_id();
    assert!(app.receive_key_numbers().is_empty());
    let left = |event: &AppEvent| matches!(event, AppEvent::Left);
    assert_eq!(
        app.take_events().iter().any(left),
        report == LeaveReport::Done
    );
    w.dispatch.fail_next(Fault::Unreachable {
        path: String::new(),
        after: 0,
    });
    assert_eq!(app.leave(now()).await, Ok(report));
    assert_eq!(app.finish_leave().await, Ok(report));
    w.dispatch.lock().faults.clear();
    let collections = app.reader().exists(key::COLLECTIONS).await;
    assert_eq!(collections, Ok(false));
    drop(app);
    let loaded = App::load(w.env(), w.protocol.clone(), World::config(), me).await;
    assert_eq!(
        loaded.map(|_| ()),
        Err(AppError::Refused(Refusal::Left)),
        "{report:?}"
    );
}

/// The signer removed `me`: the service and `identity.json` say so.
pub(super) fn removed(w: &World, me: [u8; 16]) {
    w.dispatch.revoke(me).unwrap();
    w.next_doc(|body| {
        body.apps.retain(|listed| listed.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: START,
        });
    });
}

#[tokio::test]
async fn test_leave_the_service_took_is_done() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done));
    assert!(w.dispatch.app(&app.app_id()).departed);
    assert_ended(&w, app, LeaveReport::Done).await;
}

/// The service took the leave, and its answer was lost: it refuses the next call because the
/// app departed.
#[tokio::test]
async fn test_leave_repeated_after_a_lost_answer_is_done() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "leave".into(),
    });
    app.leave(now()).await.unwrap_err();
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done));
    assert_ended(&w, app, LeaveReport::Done).await;
}

/// The signer removed the app before the user signs out, and the app hasn't heard of it. Its
/// certificate may have expired since: the service then says only that.
#[tokio::test]
async fn test_leave_of_an_app_removed_already_is_done() {
    for expired in [false, true] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        removed(&w, app.app_id());
        if expired {
            w.clock.set_ms(app.cert().expires_at() + 1);
        }
        assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done), "{expired}");
        assert_ended(&w, app, LeaveReport::Done).await;
    }
}

/// A removed app's two-step leave goes on to the wait for the readers' caches.
#[tokio::test]
async fn test_leave_in_two_steps_of_an_app_removed_already_waits_for_the_caches() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    removed(&w, app.app_id());
    let report = app.leave(LeaveMode::TwoStep).await.unwrap();
    assert!(matches!(report, LeaveReport::Removed { .. }), "{report:?}");
    assert!(!app.receive_key_numbers().is_empty());
}

/// The service refuses the leave of an app whose certificate has expired: the app stays
/// listed, and the keys go with either mode, since a wait for the removal may never end.
#[tokio::test]
async fn test_leave_with_an_expired_certificate_ends_here() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let me = app.app_id();
        w.clock.set_ms(app.cert().expires_at() + 1);
        assert_eq!(app.leave(mode).await, Ok(LeaveReport::EndedHere));
        assert!(!w.dispatch.app(&me).departed);
        assert_ended(&w, app, LeaveReport::EndedHere).await;
    }
}

/// The signer renewed the app's certificate with the same keys, and the app didn't take it yet:
/// the service takes its leave all the same.
#[tokio::test]
async fn test_leave_before_a_renewal_is_taken_is_done() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.clock.advance_ms(HOUR);
    let renewed = renew_listed(&w, &app);
    assert_ne!(renewed.hash(), app.cert().hash());
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done));
    assert!(w.dispatch.app(&app.app_id()).departed);
    assert_ended(&w, app, LeaveReport::Done).await;
}

/// The service refuses the app as not current, and `identity.json` lists it with another
/// certificate than the one it holds: the App ID stays in use under that one.
#[tokio::test]
async fn test_leave_under_a_replaced_certificate_ends_here() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let me = app.app_id();
        w.clock.advance_ms(HOUR);
        let renewed = renew_listed(&w, &app);
        assert_ne!(renewed.hash(), app.cert().hash());
        for path in ["directory", "leave"] {
            w.dispatch.fail_next(Fault::Error {
                path: path.into(),
                code: ErrorCode::NotCurrent,
                current: json!(null),
            });
        }
        assert_eq!(app.leave(mode).await, Ok(LeaveReport::EndedHere));
        let doc = w.dispatch.identity_doc().unwrap();
        assert_eq!(doc.listed_cert(&me), Some(renewed.hash()));
        assert_ended(&w, app, LeaveReport::EndedHere).await;
    }
}

/// The service refuses the app at a later generation than the one of the newest
/// `identity.json` that can be read: that document isn't the one the refusal was judged with,
/// so it doesn't explain it (Dispatch wire 7.2).
#[tokio::test]
async fn test_leave_refused_at_a_later_generation_than_the_document_ends_here() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        w.dispatch.revoke(app.app_id()).unwrap();
        w.dispatch.lock().tip.generation += 1;
        assert_eq!(app.leave(mode).await, Ok(LeaveReport::EndedHere));
        let doc = w.dispatch.identity_doc().unwrap();
        assert_eq!(doc.generation() + 1, w.dispatch.generation());
        assert_ended(&w, app, LeaveReport::EndedHere).await;
    }
}

/// The service counts the app as departed at the generation the document names, which lists
/// it still: it left.
#[tokio::test]
async fn test_leave_refused_at_the_generation_of_the_document_is_done() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.dispatch.revoke(app.app_id()).unwrap();
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done));
    assert_ended(&w, app, LeaveReport::Done).await;
}

/// The app took its renewed certificate and couldn't deliver its record under it. A refusal
/// as not current may then be for the record the service still holds, so it doesn't show that
/// the app is out.
#[tokio::test]
async fn test_leave_before_the_renewed_record_is_delivered_ends_here() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    w.clock.advance_ms(HOUR);
    let renewed = renew_listed(&w, &app);
    assert_ne!(renewed.hash(), app.cert().hash());
    for _ in 0..2 {
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
    }
    for _ in 0..2 {
        let _ = app.receive(None).await;
    }
    assert_eq!(app.cert().hash(), renewed.hash());
    assert!(app.state.pending_record.is_some());
    app.take_events();
    w.dispatch.lock().faults.clear();
    for path in ["directory", "leave"] {
        w.dispatch.fail_next(Fault::Error {
            path: path.into(),
            code: ErrorCode::NotCurrent,
            current: json!(null),
        });
    }
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::EndedHere));
    assert_ended(&w, app, LeaveReport::EndedHere).await;
}

/// The service holds no record of the app, as after a provider loss: it refuses the leave
/// without having verified it, and `identity.json` goes on listing the app.
#[tokio::test]
async fn test_leave_at_a_service_without_the_apps_record_ends_here() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    w.dispatch.lock().apps.get_mut(&me).unwrap().record = None;
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::EndedHere));
    assert_ended(&w, app, LeaveReport::EndedHere).await;
}

/// The service refuses the leave, and the newest `identity.json` can't be read at the
/// Homeserver, which has none or doesn't answer, or at the service: the app isn't known to have
/// left, and the leave ends all the same.
#[tokio::test]
async fn test_leave_refused_without_the_newest_document_ends_here() {
    for unread in ["homeserver down", "homeserver without it", "service"] {
        for mode in [now(), LeaveMode::TwoStep] {
            let w = World::new();
            let mut app = w.join("wallet").await;
            w.dispatch.revoke(app.app_id()).unwrap();
            match unread {
                "homeserver down" => w.homeserver.set_down(true),
                "homeserver without it" => w.homeserver.remove(app.identity(), IDENTITY_PATH),
                _ => w.dispatch.fail_next(Fault::Unreachable {
                    path: "/identity".into(),
                    after: 0,
                }),
            }
            let reads = w.homeserver.identity_reads(&app.identity());
            assert_eq!(
                app.leave(mode).await,
                Ok(LeaveReport::EndedHere),
                "{unread}"
            );
            assert!(w.homeserver.identity_reads(&app.identity()) <= reads + 1);
            assert_ended(&w, app, LeaveReport::EndedHere).await;
        }
    }
}

/// The identity went to another service after a provider loss, and the lost one, which
/// counts the app as departed, still answers: that says nothing about the app at the next one.
#[tokio::test]
async fn test_leave_at_a_service_the_identity_left_ends_here() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = moves::join(&w, &router).await;
        let me = app.app_id();
        w.dispatch.revoke(me).unwrap();
        declare_loss(&w, &router);
        let published = w.homeserver.identity_doc(&app.identity()).unwrap();
        assert_eq!(published.listed_cert(&me), Some(app.cert().hash()));
        assert_eq!(app.leave(mode).await, Ok(LeaveReport::EndedHere));
        assert_ended(&w, app, LeaveReport::EndedHere).await;
    }
}

/// The service's public read answers with a version behind the published one, which lists the
/// app with a renewed certificate: the App ID stays in use under that one. The leave takes
/// nothing from the document it reads.
#[tokio::test]
async fn test_leave_with_an_outdated_document_at_the_service_ends_here() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let me = app.app_id();
        let held = app.state.own_doc.version();
        w.dispatch.revoke(me).unwrap();
        let published = w
            .signer
            .sign_next(|body| {
                for listed in body.apps.iter_mut().filter(|listed| listed.app_id == me) {
                    listed.cert = [9; 32];
                }
            })
            .unwrap();
        let served = w.dispatch.identity_doc().unwrap();
        assert_eq!(served.version() + 1, published.version());
        assert_eq!(served.listed_cert(&me), Some(app.cert().hash()));
        assert_eq!(app.leave(mode).await, Ok(LeaveReport::EndedHere));
        assert_eq!(app.state.own_doc.version(), held);
        assert_ended(&w, app, LeaveReport::EndedHere).await;
    }
}

/// The signer delivered the version without the app and hasn't published it yet: the service's
/// copy shows that the app is out, also when its certificate has expired.
#[tokio::test]
async fn test_leave_of_an_app_removed_and_not_published_yet_is_done() {
    for expired in [false, true] {
        let w = World::new();
        let mut app = w.join("wallet").await;
        let published = w.homeserver.identity_doc(&app.identity()).unwrap();
        removed(&w, app.app_id());
        w.homeserver.publish(&published).unwrap();
        if expired {
            w.clock.set_ms(app.cert().expires_at() + 1);
        }
        assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done), "{expired}");
        assert_ended(&w, app, LeaveReport::Done).await;
    }
}

/// The keys couldn't be deleted after the service refused the leave. A restart loses nothing:
/// the next leave says again that the app didn't leave.
#[tokio::test]
async fn test_leave_that_ends_here_goes_on_after_a_restart() {
    let w = World::new();
    let app = w.join("wallet").await;
    let (me, expires) = (app.app_id(), app.cert().expires_at());
    drop(app);
    let faulty = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let env = w.env_on(faulty.clone());
    let mut app = App::load(env, w.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    w.clock.set_ms(expires + 1);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "leave".into(),
        after: 0,
    });
    // The leave's intent is kept; the next commit that puts it is the one that deletes the keys.
    app.leave(now()).await.unwrap_err();
    faulty.fail_put_once(b"leave");
    app.leave(now()).await.unwrap_err();
    assert!(!app.receive_key_numbers().is_empty());
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::EndedHere));
    assert_ended(&w, app, LeaveReport::EndedHere).await;
}

/// `backup` restored on the world's store, talking through `transport`.
async fn restored(w: &World, backup: &AppBackup, transport: Arc<MockTransport>) -> App {
    let env = w
        .signer
        .env_with(Arc::clone(&w.store) as Arc<dyn StateStore>, transport);
    App::restore(env, w.protocol.clone(), World::config(), backup)
        .await
        .unwrap()
}

/// A copy restored from a backup took nothing over before it registered its own receive key
/// (Dispatch spec 3.6): its leave sends nothing, and the copy in use goes on.
#[tokio::test]
async fn test_leave_of_a_restored_copy_without_a_key_of_its_own_ends_here() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let elsewhere = Arc::new(MemoryStore::new());
        let request = w.approve(&app_keys("wallet"), &["sample-a"]);
        let mut used = App::join(
            w.env_on(elsewhere),
            w.protocol.clone(),
            World::config(),
            request,
        )
        .await
        .unwrap();
        used.receive(None).await.unwrap();
        let backup = used.backup().await.unwrap();
        let transport = w.dispatch.transport();
        let mut copy = restored(&w, &backup, Arc::clone(&transport)).await;
        assert!(copy.restore_key_open());
        assert_eq!(copy.leave(mode).await, Ok(LeaveReport::EndedHere));
        assert!(transport.requests().is_empty());
        assert!(!w.dispatch.app(&used.app_id()).departed);
        assert_ended(&w, copy, LeaveReport::EndedHere).await;
        assert!(!used.receive(None).await.unwrap().stopped);
        assert_eq!(used.pause(), None);
    }
}

/// Once a restored copy registered its key, the App ID is its own, and it leaves.
#[tokio::test]
async fn test_leave_of_a_restored_copy_with_a_key_of_its_own_is_done() {
    let w = World::new();
    let mut old = w.join("wallet").await;
    let backup = old.backup().await.unwrap();
    drop(old);
    let mut copy = restored(&w, &backup, w.dispatch.transport()).await;
    copy.receive(None).await.unwrap();
    assert!(!copy.restore_key_open());
    assert_eq!(copy.leave(now()).await, Ok(LeaveReport::Done));
    assert!(w.dispatch.app(&copy.app_id()).departed);
    assert_ended(&w, copy, LeaveReport::Done).await;
}

/// `app`, whose own `identity.json` lists it no more, leaves with either mode: it left, says so
/// once, waits for the readers' caches in two steps, and tells the service nothing. A restart
/// between the steps changes none of it.
async fn assert_left_already(w: &World, mut app: App, transport: &MockTransport, mode: LeaveMode) {
    let me = app.app_id();
    assert!(App::own_unlisted_in(&app.state.own_doc, &me));
    app.take_events();
    let sent = transport.requests().len();
    let two_step = matches!(mode, LeaveMode::TwoStep);
    let report = app.leave(mode).await.unwrap();
    if !two_step {
        assert_eq!(report, LeaveReport::Done);
        assert_eq!(transport.requests().len(), sent);
        assert_ended(w, app, LeaveReport::Done).await;
        return;
    }
    let LeaveReport::Removed { delete_keys_at_ms } = report else {
        panic!("{report:?}");
    };
    assert_eq!(delete_keys_at_ms, w.clock.now_ms() + LEAVE_CACHE_MS);
    assert!(!app.receive_key_numbers().is_empty());
    let left = |event: &AppEvent| matches!(event, AppEvent::Left);
    assert_eq!(app.take_events().iter().filter(|e| left(e)).count(), 1);
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(app.leave(mode).await, Ok(report));
    w.clock.set_ms(delete_keys_at_ms);
    assert_eq!(app.leave(mode).await, Ok(LeaveReport::Done));
    assert!(app.receive_key_numbers().is_empty());
    assert!(!app.take_events().iter().any(left));
    assert_eq!(app.finish_leave().await, Ok(LeaveReport::Done));
    assert_eq!(transport.requests().len(), sent);
}

/// The signer removed the app before a copy restored from its backup signs out, and may have
/// purged it from `removed` since: no copy goes on under the App ID.
#[tokio::test]
async fn test_leave_of_a_restored_copy_of_an_app_removed_already_is_done() {
    for purged in [false, true] {
        for mode in [now(), LeaveMode::TwoStep] {
            let w = World::new();
            let mut old = w.join("wallet").await;
            let me = old.app_id();
            let backup = old.backup().await.unwrap();
            drop(old);
            removed(&w, me);
            if purged {
                w.next_doc(|body| body.removed.retain(|gone| gone.app_id != me));
            }
            let transport = w.dispatch.transport();
            let mut copy = restored(&w, &backup, Arc::clone(&transport)).await;
            copy.refresh_identity().await.unwrap();
            assert!(copy.restore_key_open());
            assert_left_already(&w, copy, &transport, mode).await;
        }
    }
}

/// Another copy took over from a paused app that knows the signer removed the app: that copy
/// doesn't go on either.
#[tokio::test]
async fn test_leave_of_a_paused_app_removed_already_is_done() {
    for mode in [now(), LeaveMode::TwoStep] {
        let w = World::new();
        let app = w.join("wallet").await;
        let me = app.app_id();
        drop(app);
        let transport = w.dispatch.transport();
        let env = w.signer.env_with(
            Arc::clone(&w.store) as Arc<dyn StateStore>,
            transport.clone(),
        );
        let mut app = App::load(env, w.protocol.clone(), World::config(), me)
            .await
            .unwrap();
        removed(&w, me);
        app.refresh_identity().await.unwrap();
        let above = other_key(&app, 1);
        let tx = app.tx().unwrap();
        app.pause_on(&above, tx).await.unwrap_err();
        assert!(app.pause().is_some());
        assert_left_already(&w, app, &transport, mode).await;
    }
}

/// The keys couldn't be deleted after the app was found out of the identity. The next leave
/// deletes them and doesn't say again that the app left.
#[tokio::test]
async fn test_leave_of_an_app_removed_already_goes_on_after_a_restart() {
    let w = World::new();
    let app = w.join("wallet").await;
    let me = app.app_id();
    drop(app);
    let faulty = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let mut app = App::load(
        w.env_on(faulty.clone()),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    removed(&w, me);
    app.refresh_identity().await.unwrap();
    assert!(matches!(
        app.leave(LeaveMode::TwoStep).await,
        Ok(LeaveReport::Removed { .. })
    ));
    faulty.fail_put_once(b"leave");
    app.leave(now()).await.unwrap_err();
    assert!(!app.receive_key_numbers().is_empty());
    let left = |event: &AppEvent| matches!(event, AppEvent::Left);
    assert_eq!(app.take_events().iter().filter(|e| left(e)).count(), 1);
    drop(app);
    let mut app = w.load(me).await;
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done));
    assert!(app.receive_key_numbers().is_empty());
    assert!(!app.take_events().iter().any(left));
}

/// The signer erased the account (Dispatch spec 12.7): the service hosts the identity no more,
/// so no leave can reach it, whether the app heard of the erasure already or not, and whether
/// `identity.json` is gone too or not. The leave ends on the device in either mode.
#[tokio::test]
async fn test_leave_of_an_erased_account_ends_here() {
    for known in [false, true] {
        for published in [false, true] {
            for mode in [now(), LeaveMode::TwoStep] {
                let w = World::new();
                let mut app = w.join("wallet").await;
                moves::signer_erases(&w).await;
                if !published {
                    w.homeserver.remove(w.alice.public(), IDENTITY_PATH);
                }
                if known {
                    let read = app.receive(None).await;
                    assert_eq!(read.is_ok(), !published, "{read:?}");
                    assert_eq!(app.state.gone.is_some(), !published);
                    app.take_events();
                }
                assert_eq!(
                    app.leave(mode).await,
                    Ok(LeaveReport::EndedHere),
                    "known {known}, published {published}"
                );
                assert_ended(&w, app, LeaveReport::EndedHere).await;
            }
        }
    }
}

/// An app that knows its account erased leaves on the device alone also where the service
/// answers nothing any more: it has nobody left to tell.
#[tokio::test]
async fn test_leave_of_an_account_known_erased_needs_no_answer() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let unreachable = |path: &str| {
        w.dispatch.fail_next(Fault::Unreachable {
            path: path.into(),
            after: 0,
        });
    };
    unreachable("directory");
    app.leave(now()).await.unwrap_err();
    assert!(!app.receive_key_numbers().is_empty(), "still served");
    moves::signer_erases(&w).await;
    w.homeserver.remove(w.alice.public(), IDENTITY_PATH);
    assert!(app.receive(None).await.unwrap().stopped);
    app.take_events();
    unreachable("leave");
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::EndedHere));
    w.dispatch.lock().faults.clear();
    assert_ended(&w, app, LeaveReport::EndedHere).await;
}

/// The app left on this device alone, still listed, and the user restores it there: the store
/// holds no naming key any more, so the restore verifies the backup's by its signed part, as
/// on another device, and the app goes on (Dispatch spec 12.4).
#[tokio::test]
async fn test_restore_over_a_store_that_was_left_goes_on() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let backup = app.backup().await.unwrap();
    w.clock.advance_ms(HOUR);
    renew_listed(&w, &app);
    for path in ["directory", "leave"] {
        w.dispatch.fail_next(Fault::Error {
            path: path.into(),
            code: ErrorCode::NotCurrent,
            current: json!(null),
        });
    }
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::EndedHere));
    drop(app);
    let mut app = restored(&w, &backup, w.dispatch.transport()).await;
    app.receive_known(None).await.unwrap();
    let (seq, _) = w.note(me, "after the restore");
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.stopped);
    assert!(received(&report.events, seq), "{:?}", report.events);
    drop(app);
    assert_eq!(w.load(me).await.app_id(), me);
}

/// A backup whose naming key its signed part doesn't bear out is refused over a store that was
/// left as over a fresh one (Dispatch spec 12.4), and the store stays as it was.
#[tokio::test]
async fn test_restore_over_a_store_that_was_left_refuses_another_naming_key() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    let mut backup = app.backup().await.unwrap();
    assert_eq!(app.leave(now()).await, Ok(LeaveReport::Done));
    drop(app);
    backup.naming = w.bob.naming_key();
    let refused = App::restore(w.env(), w.protocol.clone(), World::config(), &backup).await;
    assert_eq!(
        refused.map(|_| ()),
        Err(AppError::Refused(Refusal::BackupNamingKey))
    );
    let loaded = App::load(w.env(), w.protocol.clone(), World::config(), me).await;
    assert_eq!(loaded.map(|_| ()), Err(AppError::Refused(Refusal::Left)));
}
