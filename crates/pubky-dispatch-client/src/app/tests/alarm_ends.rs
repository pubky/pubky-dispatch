//! How an alarm ends (Dispatch spec 10.1): in the step in which the app follows a later
//! generation its own `identity.json` names, and in no other way.

use std::sync::Arc;

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::ReceiveKey;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    AppRecord, AppRecordBody, IDENTITY_PATH, ReceiveKeyBody, ReceiveKeyRecord, RemovedApp,
    RenewedCert,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::Map;

use super::awaiting_key::{approved_cert, store_parts, store_parts_at};
use super::moves::{LossProtocol, load_loss, lost_world, lost_world_beside};
use super::providers::{NEXT, Router, freeze_for, join, join_on, next_key, note_at, publish_at};
use super::*;
use crate::app::provider::{MoveRecord, MoveStep, keys};
use crate::app::state::{JoinStep, key};
use crate::app::{
    Alarm, AppError, AppEvent, DeviceKeys, HeldKeyOut, IdentityRefresh, ProviderStatus, Refusal,
};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault, Item};

const STOPPED: AppError = AppError::Refused(Refusal::Stopped);

/// The service key of alice's account.
fn service_secret() -> [u8; 32] {
    seed("service/alice")
}

/// The requests sent to `origin` so far.
fn asked(router: &Router, origin: &str) -> usize {
    router
        .log()
        .iter()
        .filter(|line| line.contains(origin))
        .count()
}

/// The sample protocol finds the service at fault, and the app stops.
async fn stop(app: &mut App) -> Alarm {
    let alarm = app
        .raise_rollback("sample", "a record went back")
        .await
        .unwrap();
    assert_eq!(app.alarm(), Some(&alarm));
    alarm
}

/// The ends told in `events`: the alarm and the generation followed.
fn ends(events: &[AppEvent]) -> Vec<(Alarm, u64)> {
    events
        .iter()
        .filter_map(|event| match event {
            AppEvent::AlarmEnded {
                alarm, generation, ..
            } => Some((alarm.clone(), *generation)),
            _ => None,
        })
        .collect()
}

/// The signer declares generation 1 lost at the same origin under the same service key,
/// which serves generation 2 from an empty state.
fn lose_in_place(w: &World, router: &Router) -> Arc<ScriptedDispatch> {
    let again =
        ScriptedDispatch::recovering(&w.alice, service_secret(), Arc::clone(&w.clock), 2, 1)
            .unwrap();
    assert_eq!(again.service_key(), w.dispatch.service_key());
    router.add(ORIGIN, &again);
    publish_at(
        w,
        &again,
        Inbox::new(ORIGIN, again.service_key()),
        2,
        Some(1),
    );
    again
}

/// The account goes on at [`NEXT`] under generation 2, with no freeze the app saw.
fn move_on(w: &World, router: &Router) -> Arc<ScriptedDispatch> {
    let next = w.dispatch.import_into_at(next_key().to_bytes(), NEXT);
    router.add(NEXT, &next);
    publish_at(w, &next, Inbox::new(NEXT, next.service_key()), 2, None);
    next
}

/// A loss declared at the same origin, under the same key, ends the alarm in the commit
/// that follows it. Until then the app asks that service nothing.
#[tokio::test]
async fn test_alarm_ends_at_a_loss_declared_in_place() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let me = app.app_id();
    w.note(me, "before");
    app.receive_known(None).await.unwrap();
    let alarm = stop(&mut app).await;

    let before = asked(&router, ORIGIN);
    assert_eq!(app.receive_known(None).await.unwrap_err(), STOPPED);
    assert_eq!(app.follow_provider().await.unwrap_err(), STOPPED);
    assert_eq!(app.check_for_move().await.unwrap_err(), STOPPED);
    assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());

    let again = lose_in_place(&w, &router);
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(ends(&report.events), [(alarm.clone(), 2)]);
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::ProviderLost {
            lost_generation: 1,
            generation: 2
        }
    )));
    assert_eq!(app.alarm(), None);
    assert_eq!(app.cursor().generation, 2);

    // As after any loss: reconcile first, then attempts and reads as ever.
    assert!(app.reconcile_mode());
    app.end_reconcile_all().await.unwrap();
    app.refresh_identity().await.unwrap();
    assert_eq!(app.may_attempt(false), Ok(()));
    let seq = note_at(&w, &again, me, "after");
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageReceived { seq: at, .. } if *at == seq
    )));

    // The store holds no alarm, and tells its end until the host acknowledges it.
    drop(app);
    let mut app = App::load(
        router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert_eq!(app.alarm(), None);
    let kept = app.unacknowledged_events().await.unwrap();
    assert_eq!(ends(&kept), [(alarm, 2)]);
    app.ack_events(kept.iter().filter_map(AppEvent::id).next_back().unwrap())
        .await
        .unwrap();
    assert!(app.pending_duty_events().await.unwrap().is_empty());
}

/// A loss recovered at another service ends the alarm too, and every protocol is told,
/// not only the one that raised it.
#[tokio::test]
async fn test_alarm_ends_at_a_loss_at_another_service() {
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let chat = Arc::new(LossProtocol {
        name: Some("chat"),
        ..LossProtocol::default()
    });
    let lost = lost_world_beside(
        Arc::clone(&store),
        &[Permission::ReplyAdd],
        false,
        false,
        vec![chat],
    )
    .await;
    let mut app = load_loss(&lost, store).await.unwrap();
    let alarm = stop(&mut app).await;
    let before = asked(&lost.router, ORIGIN);
    let report = app.receive(None).await.unwrap();
    assert_eq!(ends(&report.events), [(alarm, 2)]);
    assert_eq!(app.alarm(), None);
    assert_eq!(asked(&lost.router, ORIGIN), before);
    let kept = app.pending_duty_events().await.unwrap();
    let told = kept
        .iter()
        .find(|kept| matches!(kept.event, AppEvent::AlarmEnded { .. }))
        .unwrap();
    assert_eq!(told.owners, ["sample", "chat"]);
}

/// A move to another service ends the alarm, whether the app had begun the move before it
/// stopped or never saw the freeze. The steps the move owed at the service left are not
/// made.
#[tokio::test]
async fn test_alarm_ends_at_a_move() {
    for began in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = join(&w, &router).await;
        let me = app.app_id();
        let mut staged = None;
        if began {
            w.dispatch.freeze(&freeze_for(&w, &next_key(), 2)).unwrap();
            staged = Some(w.dispatch.import_into(next_key().to_bytes()));
            // The read of the old feed to its end breaks off, so the move still owes it.
            w.dispatch.fail_next(Fault::Unreachable {
                path: "/feed".into(),
                after: 1,
            });
            app.receive_known(None).await.unwrap_err();
            let mv: MoveRecord = app.reader().get(keys::MOVE).await.unwrap().unwrap();
            assert_eq!(mv.step, MoveStep::Seen);
        }
        let alarm = stop(&mut app).await;
        let before = asked(&router, ORIGIN);
        assert_eq!(app.receive_known(None).await.unwrap_err(), STOPPED);
        let next = staged.unwrap_or_else(|| w.dispatch.import_into_at(next_key().to_bytes(), NEXT));
        router.add(NEXT, &next);
        publish_at(&w, &next, Inbox::new(NEXT, next.service_key()), 2, None);
        let seq = note_at(&w, &next, me, "after");
        // Any call that follows the identity ends it, not only a read.
        assert_eq!(
            app.check_for_move().await.unwrap(),
            ProviderStatus::Followed { generation: 2 }
        );
        assert_eq!(app.alarm(), None);
        assert_eq!(app.may_attempt(false), Ok(()));
        let report = app.receive_known(None).await.unwrap();
        assert_eq!(ends(&report.events), [(alarm, 2)]);
        assert!(has(&report.events, |e| matches!(
            e,
            AppEvent::MessageReceived { seq: at, .. } if *at == seq
        )));
        assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());
    }
}

/// A new service key at the same origin is a later generation too.
#[tokio::test]
async fn test_alarm_ends_at_a_key_change_in_place() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let alarm = stop(&mut app).await;
    let changed = w.dispatch.change_key_into(next_key().to_bytes());
    router.add(ORIGIN, &changed);
    publish_at(
        &w,
        &changed,
        Inbox::new(ORIGIN, changed.service_key()),
        2,
        None,
    );
    let report = app.receive(None).await.unwrap();
    assert_eq!(ends(&report.events), [(alarm, 2)]);
    assert_eq!(app.alarm(), None);
}

/// Nothing but a later generation of the verified newest document ends the alarm: not a
/// newer version at the same generation, an older version naming a later one, a document
/// that doesn't verify, a Homeserver that doesn't answer, or the time and a restart. The
/// service serves the app well all the while, and is asked nothing.
#[tokio::test]
async fn test_alarm_stays_without_a_verified_later_generation() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let me = app.app_id();
    let alarm = stop(&mut app).await;
    let before = asked(&router, ORIGIN);

    // The app sees the second of two versions only.
    w.next_doc(|_| {});
    let newer = w.next_doc(|body| body.data_epoch += 1);
    // The new epoch's keys would be the service's to serve: they wait.
    assert!(matches!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert_eq!(app.own_identity().version(), newer.version());

    let mut older = newer.body().clone();
    older.version -= 1;
    older.generation = 2;
    older.inbox = Inbox::new(NEXT, next_key().verifying_key().to_bytes());
    let older = IdentityDoc::sign(&w.alice, older).unwrap();
    w.homeserver.publish(&older).unwrap();
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert_eq!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Older {
            served: older.version()
        }
    );

    let mut forged = newer.body().clone();
    forged.version += 1;
    forged.generation = 2;
    forged.inbox = Inbox::new(NEXT, next_key().verifying_key().to_bytes());
    let forged = IdentityDoc::sign(&w.alice, forged).unwrap();
    let forged = SignedDoc {
        body: forged.signed().body.clone(),
        sig: newer.signed().sig.clone(),
    };
    w.homeserver.put(
        w.alice.public(),
        IDENTITY_PATH,
        serde_json::to_vec(&forged).unwrap(),
    );
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert!(app.refresh_identity().await.is_err());

    w.homeserver.set_down(true);
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    w.homeserver.set_down(false);
    w.homeserver.publish(&newer).unwrap();
    w.clock.advance_ms(30 * 86_400_000);
    let mut app = App::load(
        router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert_eq!(app.alarm(), Some(&alarm));
    assert_eq!(app.may_attempt(false), Err(Refusal::Stopped));
    assert_eq!(app.own_identity().version(), newer.version());
    assert!(ends(&app.unacknowledged_events().await.unwrap()).is_empty());
    assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());
}

/// An alarm at the service followed next is a new one: that service must extend what the
/// app verified before it stopped. It ends at the generation after.
#[tokio::test]
async fn test_alarm_at_the_next_service_stands_on_its_own() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let me = app.app_id();
    // The next service took the account over from before the last entry the app read.
    let next = w.dispatch.import_into_at(next_key().to_bytes(), NEXT);
    w.note(me, "missing in the import");
    app.receive(None).await.unwrap();
    let first = stop(&mut app).await;
    router.add(NEXT, &next);
    publish_at(&w, &next, Inbox::new(NEXT, next.service_key()), 2, None);

    let error = app.receive(None).await.unwrap_err();
    let AppError::Alarm(second) = error else {
        panic!("{error:?}");
    };
    assert!(matches!(second, Alarm::Rollback { .. }), "{second:?}");
    assert_eq!(app.alarm(), Some(&second));
    let told = app.take_events();
    assert_eq!(ends(&told), [(first, 2)]);
    assert!(has(&told, |e| *e == AppEvent::Alarm(second.clone())));
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert_eq!(app.may_attempt(false), Err(Refusal::Stopped));

    // The signer declares that generation lost, in place.
    let again =
        ScriptedDispatch::recovering(&w.alice, next_key().to_bytes(), Arc::clone(&w.clock), 3, 2)
            .unwrap();
    router.add(NEXT, &again);
    publish_at(
        &w,
        &again,
        Inbox::new(NEXT, again.service_key()),
        3,
        Some(2),
    );
    let report = app.receive(None).await.unwrap();
    assert_eq!(ends(&report.events), [(second, 3)]);
    assert_eq!(app.alarm(), None);
}

/// Two bodies of the own `identity.json` at one version stop the app; the document of a
/// later generation, which names the authority to go on with, ends that alarm.
#[tokio::test]
async fn test_alarm_of_an_equivocation_ends_at_a_later_generation() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let doc = w.next_doc(|_| {});
    app.receive(None).await.unwrap();
    let mut body = doc.body().clone();
    body.data_epoch += 1;
    let other = IdentityDoc::sign(&w.alice, body).unwrap();
    w.dispatch.deliver_identity(&other).unwrap();
    let alarm = Alarm::Equivocation {
        version: doc.version(),
    };
    assert_eq!(
        app.receive(None).await.unwrap_err(),
        AppError::Alarm(alarm.clone())
    );
    w.homeserver.publish(&doc).unwrap();
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    lose_in_place(&w, &router);
    let report = app.receive(None).await.unwrap();
    assert_eq!(ends(&report.events), [(alarm, 2)]);
    assert_eq!(app.alarm(), None);
}

/// The alarm ends with the commit that follows the later generation: one that failed
/// leaves the app stopped, and one whose answer was lost ends it once.
#[tokio::test]
async fn test_alarm_ends_with_the_commit_that_follows() {
    for applied in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let store = Arc::new(FaultStore::new(
            Arc::clone(&w.store) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        let mut app = join_on(
            &w,
            &router,
            Arc::clone(&store) as Arc<dyn StateStore>,
            w.protocol.clone(),
            &[Permission::ReplyAdd],
        )
        .await;
        let alarm = stop(&mut app).await;
        move_on(&w, &router);
        if applied {
            store.apply_put_once_as_unknown(key::META.as_bytes());
        } else {
            store.fail_put_once(key::META.as_bytes());
        }
        app.receive(None).await.unwrap_err();
        if !applied {
            assert_eq!(app.alarm(), Some(&alarm));
            assert!(app.reader().exists(key::ALARM).await.unwrap());
        }
        let report = app.receive(None).await.unwrap();
        assert_eq!(ends(&report.events), [(alarm, 2)]);
        assert_eq!(app.alarm(), None);
        assert!(!app.reader().exists(key::ALARM).await.unwrap());
        assert_eq!(app.cursor().generation, 2);
    }
}

/// The document the Homeserver's event stream names is taken while stopped, and followed at
/// the next read. A document that removes the app is met as ever.
#[tokio::test]
async fn test_alarm_stopped_app_takes_its_newest_document() {
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let lost = lost_world(Arc::clone(&store)).await;
    let mut app = load_loss(&lost, store).await.unwrap();
    let alarm = stop(&mut app).await;
    assert!(matches!(
        app.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    assert_eq!(app.alarm(), Some(&alarm));
    assert_eq!(app.may_attempt(false), Err(Refusal::Stopped));
    let report = app.receive(None).await.unwrap();
    assert_eq!(ends(&report.events), [(alarm, 2)]);

    let w = World::new();
    let mut app = w.join("wallet").await;
    let me = app.app_id();
    stop(&mut app).await;
    let at = w.clock.now_ms();
    w.next_doc(|body| {
        body.apps.retain(|listed| listed.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from: at,
        });
    });
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped);
    assert!(has(&report.events, |e| *e == AppEvent::Removed));
    assert_eq!(app.follow_provider().await.unwrap(), ProviderStatus::Gone);
}

/// A renewal and a new data epoch learned of while stopped ask the service nothing: the app
/// takes both at the service it goes on at.
#[tokio::test]
async fn test_alarm_stopped_app_takes_a_renewal_where_it_goes_on() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let me = app.app_id();
    let old = app.cert().clone();
    w.clock.advance_ms(1000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(e, AppEvent::RenewalSeen)));
    stop(&mut app).await;
    let before = asked(&router, ORIGIN);
    w.next_doc(|body| {
        body.data_epoch += 1;
        body.apps.retain(|listed| listed.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old.hash(),
            until: None,
        });
    });
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());
    assert_eq!(app.cert().hash(), old.hash());
    move_on(&w, &router);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(app.alarm(), None);
    assert_eq!(app.cert().hash(), renewed.hash());
    assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());
}

/// The signer renews the certificate of `app`, which keeps the renewal it reads and stops
/// before a document lists it. That document closes the earlier certificate's window.
async fn stop_before_a_renewal(w: &World, app: &mut App, scopes: &[&str]) -> AppCert {
    let me = app.app_id();
    let old = app.cert().hash();
    w.clock.advance_ms(1000);
    let renewed = cert_for(&w.alice, &app_keys("wallet"), w.clock.now_ms(), scopes);
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(e, AppEvent::RenewalSeen)));
    stop(app).await;
    let until = w.clock.now_ms();
    w.next_doc(|body| {
        body.apps.retain(|listed| listed.app_id != me);
        body.apps.push(ListedApp {
            app_id: me,
            cert: renewed.hash(),
        });
        body.renewed.push(RenewedCert {
            app_id: me,
            cert: old,
            until: Some(until),
        });
    });
    w.clock.advance_ms(600_000);
    renewed
}

/// A renewal the app couldn't take while stopped goes in its registration at the service it
/// goes on at, which takes no record under the earlier certificate once its window closed.
/// It is sent once, and nothing goes before it.
#[tokio::test]
async fn test_alarm_renewal_goes_with_the_next_registration() {
    for next in [Next::Loss, Next::Move, Next::NewKey] {
        for (reloaded, devices) in [(false, false), (true, false), (false, true)] {
            let case = format!("{next:?}, reloaded {reloaded}, several devices {devices}");
            let w = World::new();
            let router = Router::of(&w);
            let mut app = join(&w, &router).await;
            app.set_multi_device(devices).await.unwrap();
            let me = app.app_id();
            let renewed = stop_before_a_renewal(&w, &mut app, &["sample-a"]).await;
            assert_eq!(app.receive_known(None).await.unwrap_err(), STOPPED);
            if reloaded {
                app = reload(&w, &router).await;
            }
            let puts = |service: &ScriptedDispatch| {
                service
                    .applied()
                    .iter()
                    .filter(|op| matches!(op.body().kind, OpKind::AppPut { .. }))
                    .count()
            };
            let service = next.follow(&w, &router);
            let before = puts(&service);
            app.receive_known(None).await.expect(&case);
            assert_eq!(app.alarm(), None, "{case}");
            assert_eq!(app.cert().hash(), renewed.hash(), "{case}");
            let held = service.app(&me).record.unwrap();
            let held = AppRecord::verify(&held, &w.alice.public()).unwrap();
            assert_eq!(held.cert().hash(), renewed.hash(), "{case}");
            assert_eq!(puts(&service), before + 1, "{case}");
            assert!(app.state.pending_record.is_none(), "{case}");
            app = reload(&w, &router).await;
            assert!(app.state.pending_record.is_none(), "{case}");
            let seq = note_at(&w, &service, me, "after");
            let report = app.receive_known(None).await.expect(&case);
            assert!(
                has(&report.events, |e| matches!(
                    e,
                    AppEvent::MessageReceived { seq: at, .. } if *at == seq
                )),
                "{case}"
            );
        }
    }
}

/// The scopes of an app whose renewal can remove one and leave it its messages.
const TWO_SCOPES: [&str; 2] = ["sample-a", "sample-c"];

async fn join_with_two_scopes(w: &World, router: &Router) -> App {
    App::join(
        router.env(w, Arc::clone(&w.store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        w.approve(&app_keys("wallet"), &TWO_SCOPES),
    )
    .await
    .unwrap()
}

/// Another device of the app, which shares its keys with this one.
struct OtherDevice {
    key: ReceiveKey,
}

impl OtherDevice {
    /// It makes the receive key after `app`'s first and shares the key's `kid`.
    async fn of(app: &mut App) -> Self {
        app.set_multi_device(true).await.unwrap();
        let key = ReceiveKey::generate(1).unwrap();
        let known = vec![(pubky_dispatch_core::enc::b64(&key.kid), 1)];
        app.take_device_keys(DeviceKeys {
            receive_keys: Vec::new(),
            known,
            rotation_ms: 0,
            generation: app.cursor().generation,
        })
        .await
        .unwrap();
        Self { key }
    }

    fn record(&self, cert: &AppCert) -> SignedDoc {
        let body = ReceiveKeyBody::new(cert, &self.key);
        let record = ReceiveKeyRecord::sign(&app_keys("wallet"), cert, body).unwrap();
        record.signed().clone()
    }

    /// It registers its key at `service`, with a record of its own under `cert` first where
    /// the service holds none.
    fn register(&self, w: &World, service: &ScriptedDispatch, cert: &AppCert) {
        if service.app(&cert.app_id()).record.is_none() {
            self.put_record(w, service, cert);
        }
        let record = self.record(cert);
        service
            .app_op(&app_keys("wallet"), OpKind::ReceiveKeyPut { record })
            .unwrap();
    }

    /// It delivers a record of its own under `cert`, dated now.
    fn put_record(&self, w: &World, service: &ScriptedDispatch, cert: &AppCert) {
        let body = AppRecordBody::new(cert, Vec::new(), w.clock.now_ms());
        let record = AppRecord::sign(&app_keys("wallet"), body).unwrap();
        let record = record.signed().clone();
        service
            .app_op(&app_keys("wallet"), OpKind::AppPut { record })
            .unwrap();
    }

    /// It shares the key itself.
    async fn share(&self, app: &mut App) {
        let record = self.record(app.cert());
        app.take_device_keys(DeviceKeys {
            receive_keys: vec![HeldKeyOut {
                key: self.key.clone(),
                record,
                registered: true,
            }],
            known: Vec::new(),
            rotation_ms: 0,
            generation: app.cursor().generation,
        })
        .await
        .unwrap();
    }
}

/// The record `service` holds for `app` is the one the app holds, and none is left to send.
fn assert_delivered(app: &App, service: &ScriptedDispatch, case: &str) {
    let held = service.app(&app.app_id()).record;
    assert_eq!(held.as_ref(), Some(app.record()), "{case}");
    assert!(app.state.pending_record.is_none(), "{case}");
}

/// A service that refuses the registration for its receive key took nothing of it, the
/// record for the renewal neither: that one is still sent, and the app reads on. The key is
/// refused when the renewal removed a scope, which cut the key off, and when another device
/// of the app registered the next one.
#[tokio::test]
async fn test_alarm_renewal_outlasts_a_refused_registration() {
    for next in [Next::Loss, Next::Move, Next::NewKey] {
        for (rotated, reloaded) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = format!("{next:?}, rotated {rotated}, reloaded {reloaded}");
            let w = World::new();
            let router = Router::of(&w);
            let mut app = join_with_two_scopes(&w, &router).await;
            let me = app.app_id();
            let other = match rotated {
                true => Some(OtherDevice::of(&mut app).await),
                false => None,
            };
            let scopes = if rotated {
                &TWO_SCOPES[..]
            } else {
                &TWO_SCOPES[..1]
            };
            let renewed = stop_before_a_renewal(&w, &mut app, scopes).await;
            if reloaded {
                app = reload(&w, &router).await;
            }
            let service = next.follow(&w, &router);
            if let Some(other) = &other {
                other.register(&w, &service, &renewed);
            }
            for _ in 0..2 {
                app.receive_known(None).await.expect(&case);
            }
            assert_eq!(app.alarm(), None, "{case}");
            assert_eq!(app.cert().hash(), renewed.hash(), "{case}");
            assert_delivered(&app, &service, &case);
            app = reload(&w, &router).await;
            if let Some(other) = &other {
                other.share(&mut app).await;
            }
            let seq = note_at(&w, &service, me, "after");
            let report = app.receive_known(None).await.expect(&case);
            assert_eq!(received(&report.events), vec![seq], "{case}");
        }
    }
}

/// A change of the app's record not delivered yet goes on to the next service, also when
/// that one refuses the registration for the receive key. A service that recovers from a
/// loss holds the other device's record, which stays: the change is held aside for its
/// protocol.
#[tokio::test]
async fn test_kept_record_change_outlasts_a_refused_registration() {
    for next in [Next::Loss, Next::Move, Next::NewKey] {
        for reloaded in [false, true] {
            let case = format!("{next:?}, reloaded {reloaded}");
            let w = World::new();
            let router = Router::of(&w);
            let mut app = join(&w, &router).await;
            let cert = app.cert().clone();
            let other = OtherDevice::of(&mut app).await;
            w.clock.advance_ms(1000);
            w.dispatch.fail_next(Fault::Unanswered {
                path: "/ops".into(),
                after: 0,
            });
            let change = change_unsent(&mut app).await;
            w.clock.advance_ms(1000);
            let service = next.follow(&w, &router);
            other.register(&w, &service, &cert);
            app.refresh_identity().await.unwrap();
            if reloaded {
                app = reload(&w, &router).await;
            }
            for _ in 0..2 {
                app.receive(None).await.expect(&case);
            }
            assert_delivered(&app, &service, &case);
            assert_change_kept(&mut app, change, matches!(next, Next::Loss), &case).await;
        }
    }
}

/// The app's protocol changes its member, in a record that can't be delivered now.
async fn change_unsent(app: &mut App) -> Map<String, Value> {
    let change = json!({ "a": 1 }).as_object().unwrap().clone();
    app.set_protocol_member("sample", Some(change.clone()), None)
        .await
        .unwrap_err();
    assert!(app.state.pending_record.is_some());
    change
}

/// `change` is in the app's record, or, `aside`, held aside for its protocol.
async fn assert_change_kept(app: &mut App, change: Map<String, Value>, aside: bool, case: &str) {
    let record = AppRecord::verify(app.record(), &app.identity()).unwrap();
    let held = app.held_record_edit("sample").await.unwrap();
    let held = held.map(|edit| edit.member);
    if aside {
        assert_eq!(record.body().protocol("sample"), None, "{case}");
        assert_eq!(held, Some(Some(change)), "{case}");
    } else {
        assert_eq!(record.body().protocol("sample"), Some(&change), "{case}");
        assert_eq!(held, None, "{case}");
    }
}

/// The registration after a loss is applied and its answer lost. A change made since goes in
/// the next try, which another device's later record refuses: only the first try's record
/// was taken, so the change is still the app's to deliver.
#[tokio::test]
async fn test_kept_record_change_outlasts_a_registration_answered_before() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    let cert = app.cert().clone();
    let other = OtherDevice::of(&mut app).await;
    let service = Next::Loss.follow(&w, &router);
    app.refresh_identity().await.unwrap();
    service.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    app.receive(None).await.unwrap_err();
    assert!(service.app(&app.app_id()).record.is_some());
    w.clock.advance_ms(1000);
    let change = change_unsent(&mut app).await;
    w.clock.advance_ms(1000);
    other.put_record(&w, &service, &cert);
    for _ in 0..2 {
        app.receive(None).await.unwrap();
    }
    assert_delivered(&app, &service, "");
    assert_change_kept(&mut app, change, true, "").await;
}

/// An app whose first registration alice's service didn't answer, applied there or not,
/// loaded again as after a restart.
async fn join_unanswered(w: &World, router: &Router, applied: bool) -> App {
    let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
    let path = "/ops".to_owned();
    w.dispatch.fail_next(if applied {
        Fault::LoseAnswer { path }
    } else {
        Fault::Unanswered { path, after: 0 }
    });
    App::join(
        router.env(w, store),
        w.protocol.clone(),
        World::config(),
        w.approve(&app_keys("wallet"), &["sample-a"]),
    )
    .await
    .map(|_| ())
    .unwrap_err();
    let app = reload(w, router).await;
    assert!(matches!(app.state.join, JoinStep::Registering { .. }));
    assert_eq!(w.dispatch.app(&app.app_id()).record.is_some(), applied);
    app
}

async fn reload(w: &World, router: &Router) -> App {
    App::load(
        router.env(w, Arc::clone(&w.store) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap()
}

/// An app that stopped before its registration was answered doesn't send it again: that
/// asks the service it stopped at.
#[tokio::test]
async fn test_alarm_stopped_app_sends_no_owed_registration() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join_unanswered(&w, &router, false).await;
    stop(&mut app).await;
    let before = asked(&router, ORIGIN);
    assert_eq!(app.receive(None).await.unwrap_err(), STOPPED);
    assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());
}

/// How the signer goes on from generation 1.
#[derive(Clone, Copy, Debug)]
enum Next {
    Loss,
    Move,
    NewKey,
}

impl Next {
    /// The service of generation 2, named in the published `identity.json`.
    fn follow(self, w: &World, router: &Router) -> Arc<ScriptedDispatch> {
        match self {
            Next::Loss => {
                let service = ScriptedDispatch::recovering(
                    &w.alice,
                    next_key().to_bytes(),
                    Arc::clone(&w.clock),
                    2,
                    1,
                )
                .unwrap();
                router.remove(ORIGIN);
                router.add(NEXT, &service);
                let inbox = Inbox::new(NEXT, service.service_key());
                publish_at(w, &service, inbox, 2, Some(1));
                service
            }
            Next::Move => {
                let service = move_on(w, router);
                router.remove(ORIGIN);
                service
            }
            Next::NewKey => {
                let service = w.dispatch.change_key_into(next_key().to_bytes());
                router.add(ORIGIN, &service);
                let inbox = Inbox::new(ORIGIN, service.service_key());
                publish_at(w, &service, inbox, 2, None);
                service
            }
        }
    }
}

/// A first registration never answered ends with its generation: the app registers at the
/// later one instead and reads on there, stopped on an alarm before or not, and whether or
/// not the earlier service applied it. What was accepted for it since is received, and the
/// key bundle parts stored for it before that registration are taken (Dispatch spec 3.5).
#[tokio::test]
async fn test_unanswered_registration_ends_with_its_generation() {
    for next in [Next::Loss, Next::Move, Next::NewKey] {
        for (alarmed, applied) in [(true, false), (true, true), (false, false), (false, true)] {
            let case = format!("{next:?}, alarmed {alarmed}, applied {applied}");
            let w = World::new();
            let router = Router::of(&w);
            let mut app = join_unanswered(&w, &router, applied).await;
            let me = app.app_id();
            let alarm = match alarmed {
                true => Some(stop(&mut app).await),
                false => None,
            };
            let waiting = applied.then(|| w.note(me, "before").0);
            let service = next.follow(&w, &router);
            // A rotation there that isn't delivered yet: the part lies before the registration.
            store_parts_at(&w, &service, me, app.cert(), 2, 2);
            // As the Homeserver's event stream has the host do.
            app.refresh_identity().await.unwrap();
            let mut events = app.receive_known(None).await.expect(&case).events;
            assert_eq!(app.state.join, JoinStep::Done, "{case}");
            assert!(app.scope_key(2, "sample-a").is_some(), "{case}");
            assert_eq!(app.cursor().generation, 2, "{case}");
            assert!(service.app(&me).record.is_some(), "{case}");
            let after = note_at(&w, &service, me, "after");
            events.extend(app.receive_known(None).await.expect(&case).events);
            assert_eq!(
                ends(&events),
                alarm
                    .map(|alarm| (alarm, 2))
                    .into_iter()
                    .collect::<Vec<_>>(),
                "{case}"
            );
            // A provider loss starts a new sequence without the entries of the lost one.
            let expected = match next {
                Next::Loss => vec![after],
                Next::Move | Next::NewKey => waiting.into_iter().chain([after]).collect(),
            };
            assert_eq!(received(&events), expected, "{case}");
            assert_eq!(app.alarm(), None, "{case}");
            assert!(!app.chain_gap(), "{case}");

            // The store says the same after a restart.
            let mut app = reload(&w, &router).await;
            assert_eq!(app.cursor().generation, 2, "{case}");
            let last = note_at(&w, &service, me, "last");
            let report = app.receive_known(None).await.expect(&case);
            assert!(
                has(&report.events, |e| matches!(
                    e,
                    AppEvent::MessageReceived { seq, .. } if *seq == last
                )),
                "{case}"
            );
        }
    }
}

/// An app that registered and followed a move before its first read: its feed goes on from the
/// registration at the earlier service, past the part stored for it there, which it still
/// takes before its cursor moves (Dispatch spec 3.5).
#[tokio::test]
async fn test_move_before_the_first_read_keeps_the_parts_to_take() {
    let w = World::new();
    let router = Router::of(&w);
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let cert = approved_cert(&request);
    store_parts(&w, cert.app_id(), &cert, 2, 2);
    let env = router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>);
    let mut app = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    Next::Move.follow(&w, &router);
    app.refresh_identity().await.unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(app.cursor().generation, 2);
    assert!(app.scope_key(2, "sample-a").is_some());
}

/// An account frozen before the first registration arrived refuses it: the app waits for
/// the move, and registers at the next service.
#[tokio::test]
async fn test_unanswered_registration_waits_for_a_move() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join_unanswered(&w, &router, false).await;
    let me = app.app_id();
    w.dispatch.freeze(&freeze_for(&w, &next_key(), 2)).unwrap();
    let next = w.dispatch.import_into(next_key().to_bytes());
    router.add(NEXT, &next);
    assert!(app.receive_known(None).await.unwrap().stopped);
    publish_at(&w, &next, Inbox::new(NEXT, next.service_key()), 2, None);
    app.receive_known(None).await.unwrap();
    let seq = note_at(&w, &next, me, "after");
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageReceived { seq: at, .. } if *at == seq
    )));
}

/// A stopped app that another copy took over from pauses where it goes on, before it
/// attempts anything there. Its alarm ends all the same, and a protocol's further evidence
/// doesn't replace the alarm held until then.
#[tokio::test]
async fn test_alarm_ends_into_the_pause_of_a_copy_left_behind() {
    for lost in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = join(&w, &router).await;
        let cert = app.cert().clone();
        let alarm = stop(&mut app).await;
        assert_eq!(app.raise_rollback("sample", "again").await.unwrap(), alarm);
        let next = if lost {
            let next = lose_in_place(&w, &router);
            next.app_op(
                &app_keys("wallet"),
                OpKind::AppPut {
                    record: app.record().clone(),
                },
            )
            .unwrap();
            other_copy_registers(&next, &cert, 1);
            next
        } else {
            other_copy_registers(&w.dispatch, &cert, 1);
            move_on(&w, &router)
        };
        let applied = next.applied().len();
        let report = app.receive(None).await.unwrap();
        assert!(report.stopped, "lost {lost}");
        assert_eq!(ends(&report.events), [(alarm, 2)]);
        assert_eq!(elsewhere(&report.events).len(), 1);
        assert_eq!(app.alarm(), None);
        assert_eq!(app.pause().map(|pause| pause.n), Some(1), "lost {lost}");
        assert_eq!(app.may_attempt(false), Err(Refusal::Paused));
        assert_eq!(next.applied().len(), applied, "lost {lost}");
    }
}

/// Every `seq` a message was received at in `events`.
fn received(events: &[AppEvent]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|event| match event {
            AppEvent::MessageReceived { seq, .. } => Some(*seq),
            _ => None,
        })
        .collect()
}

/// Where an earlier service took the first registration, the app checks the whole sequence
/// it is shown up to the head: a service that leaves an item out of it has rolled back.
#[tokio::test]
async fn test_unanswered_registration_checks_the_sequence_from_its_start() {
    for next in [Next::Move, Next::NewKey] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = join_unanswered(&w, &router, true).await;
        w.next_doc(|_| {});
        let service = next.follow(&w, &router);
        let left_out = service.tip_seq() - 1;
        service
            .lock()
            .items
            .retain(|item| !matches!(item, Item::Chain { seq, .. } if *seq == left_out));
        app.refresh_identity().await.unwrap();
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
            "{next:?}: {error:?}"
        );
    }
}

/// The head the next service shows before it takes the registration counts from then on: one
/// that shows less afterwards has rolled back.
#[tokio::test]
async fn test_unanswered_registration_holds_the_next_service_to_its_head() {
    for next in [Next::Move, Next::NewKey] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = join_unanswered(&w, &router, true).await;
        let service = next.follow(&w, &router);
        w.clock.advance_ms(1000);
        let now = w.clock.now_ms();
        let cert = cert_for(&w.alice, &app_keys("wallet"), now, &["sample-a"]);
        service
            .signer_op(OpKind::CertPut {
                target_app_id: app.app_id(),
                cert: cert.signed().clone(),
            })
            .unwrap();
        let head = service.tip_seq();
        service.fail_next(Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
        app.refresh_identity().await.unwrap();
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Transport(_)),
            "{next:?}: {error:?}"
        );
        service.roll_back_to(head - 1);
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
            "{next:?}: {error:?}"
        );
    }
}

/// Where the sequence starts at a checkpoint, what lies before it can't be checked: the app
/// says so, raises no alarm, and receives what it is shown. A checkpoint at the very head
/// the service just answered is no different: the items before it went by the service's rule.
#[tokio::test]
async fn test_unanswered_registration_tells_a_checkpoint_it_goes_on_from() {
    for at_head in [false, true] {
        let w = World::new();
        let retention = crate::testing::Retention {
            checkpoint_behind: 3,
            at_head,
            ..crate::testing::Retention::default()
        };
        if !at_head {
            w.dispatch.set_retention(Some(retention));
        }
        for _ in 0..6 {
            w.next_doc(|_| {});
        }
        let router = Router::of(&w);
        let mut app = join_unanswered(&w, &router, true).await;
        let service = Next::NewKey.follow(&w, &router);
        if at_head {
            w.clock.advance_ms(31 * 86_400_000);
            service.set_retention(Some(retention));
        }
        let seq = note_at(&w, &service, app.app_id(), "after");
        let head = service.tip_seq();
        // The directory it registered from is older than the checkpoint, so it is checked
        // again before the note is handed over.
        let mut report = app.receive_known(None).await.unwrap();
        while report.more {
            let next = app.receive_known(None).await.unwrap();
            report.events.extend(next.events);
            report.more = next.more;
        }
        let (checkpoint, dropped) = service.retained();
        assert!(dropped > 0, "nothing dropped, at the head {at_head}");
        assert_eq!(checkpoint.unwrap().seq == head, at_head, "the checkpoint");
        assert_eq!(app.alarm(), None);
        assert!(app.chain_gap());
        assert!(has(&report.events, |e| matches!(
            e,
            AppEvent::ContinuityUnverified {
                verified_seq: 0,
                ..
            }
        )));
        assert_eq!(received(&report.events), [seq], "at the head {at_head}");
    }
}

/// A registration the next service refuses as it stands leaves the app reading on there,
/// whether that service held a record of the app before or not.
#[tokio::test]
async fn test_unanswered_registration_refused_at_the_next_service_reads_on() {
    for applied in [false, true] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = join_unanswered(&w, &router, applied).await;
        let me = app.app_id();
        let mut expected: Vec<u64> = applied
            .then(|| w.note(me, "before").0)
            .into_iter()
            .collect();
        let service = Next::Move.follow(&w, &router);
        service.fail_next(Fault::Error {
            path: "/ops".into(),
            code: ErrorCode::Conflict,
            current: Value::Null,
        });
        app.refresh_identity().await.unwrap();
        let mut events = Vec::new();
        for _ in 0..2 {
            // Without a record there, the registration still has to go.
            match app.receive_known(None).await {
                Ok(report) => events.extend(report.events),
                Err(error) => {
                    assert!(!applied, "{error:?}");
                    assert_eq!(error.code(), Some(ErrorCode::Conflict));
                }
            }
        }
        expected.push(note_at(&w, &service, me, "after"));
        events.extend(app.receive_known(None).await.unwrap().events);
        assert_eq!(received(&events), expected, "applied {applied}");
    }
}

/// The record can change before the registration goes again, so the next service applies a
/// batch whose key it holds already: what was accepted for that key is still received.
#[tokio::test]
async fn test_unanswered_registration_with_a_later_record_skips_nothing() {
    for next in [Next::Move, Next::NewKey] {
        let w = World::new();
        let router = Router::of(&w);
        let mut app = join_unanswered(&w, &router, true).await;
        let me = app.app_id();
        let before = w.note(me, "before").0;
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
        let member = json!({ "a": 1 }).as_object().cloned();
        app.set_protocol_member("sample", member, None)
            .await
            .unwrap_err();
        let service = next.follow(&w, &router);
        app.refresh_identity().await.unwrap();
        let mut events = app.receive_known(None).await.unwrap().events;
        let after = note_at(&w, &service, me, "after");
        events.extend(app.receive_known(None).await.unwrap().events);
        assert_eq!(received(&events), [before, after], "{next:?}");
        assert!(!app.chain_gap(), "{next:?}");
    }
}

/// A notification's reads ask the service nothing either while the app is stopped.
#[tokio::test]
async fn test_alarm_stopped_app_reads_nothing_for_a_notification() {
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join(&w, &router).await;
    w.note(app.app_id(), "waiting");
    stop(&mut app).await;
    let before = asked(&router, ORIGIN);
    assert_eq!(app.peek().await.unwrap_err(), STOPPED);
    assert_eq!(app.begin_display_read().await.unwrap_err(), STOPPED);
    assert!(app.pending_display_read().is_none());
    assert_eq!(asked(&router, ORIGIN), before, "{:?}", router.log());
}
