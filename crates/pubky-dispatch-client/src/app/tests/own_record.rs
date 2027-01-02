//! The app's own record as its protocols change it: a member, `accepts` and `expires_at`,
//! re-signed, delivered with `app.put` and then published on the Homeserver (Dispatch spec
//! 4.2, 12.1 step 2; Dispatch wire 2.1, 3.2, 6.2), and signing under a protocol's own label
//! (Dispatch spec 13.2).

mod load_base;
mod load_base_cases;
mod restore_base;
mod restore_publication;
mod unread_entry;

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::labels;
use pubky_dispatch_core::records::{AppRecord, AppRecordBody, Inbox, app_record_path};
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::Map;

use super::*;
use crate::app::{
    AppError, AppEvent, LeaveMode, LeaveReport, PUBLISHED_CHECK_MS, Publication, Refusal,
    UserConfirmed,
};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::Fault;

/// The protocol name the tests' member goes under.
const PROTO: &str = "sample";

/// An app that publishes its record.
fn publishing() -> AppConfig {
    AppConfig {
        publishes_record: true,
        ..AppConfig::default()
    }
}

fn member(value: Value) -> Option<Map<String, Value>> {
    match value {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn record_of(app: &App) -> AppRecord {
    AppRecord::verify(app.record(), &app.identity()).unwrap()
}

#[track_caller]
pub(super) fn delivers(w: &World, record: &AppRecord) {
    w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
}

async fn edit_with_lost_answer(w: &World, app: &mut App) -> Result<Publication, AppError> {
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
}

async fn edit_while_unreachable(w: &World, app: &mut App) -> Result<Publication, AppError> {
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
}

impl World {
    async fn join_publishing(&self, name: &str) -> App {
        let request = self.approve(&app_keys(name), &["sample-a"]);
        let app = App::join(self.env(), self.protocol.clone(), publishing(), request)
            .await
            .unwrap();
        self.clock.advance_ms(1);
        app
    }

    async fn load_publishing_on(&self, store: Arc<dyn StateStore>, app: [u8; 16]) -> App {
        App::load(self.env_on(store), self.protocol.clone(), publishing(), app)
            .await
            .unwrap()
    }

    /// The record the Homeserver holds for `app`, as its bytes.
    fn published(&self, app: [u8; 16]) -> Option<Vec<u8>> {
        self.homeserver
            .file(self.alice.public(), &app_record_path(&app))
    }

    /// How many times the app's record path was written to.
    fn record_writes(&self, app: [u8; 16]) -> u64 {
        self.homeserver
            .writes(&self.alice.public(), &app_record_path(&app))
    }

    /// The record the Dispatch holds for `app`.
    fn held(&self, app: [u8; 16]) -> Option<SignedDoc> {
        self.dispatch.app(&app).record
    }

    /// How many `app.put` operations the Dispatch applied.
    fn app_puts(&self) -> usize {
        self.dispatch
            .applied()
            .iter()
            .filter(|op| matches!(op.body().kind, OpKind::AppPut { .. }))
            .count()
    }
}

fn bytes_of(record: &SignedDoc) -> Vec<u8> {
    serde_json::to_vec(record).unwrap()
}

#[tokio::test]
async fn test_own_record_join_publishes_the_delivered_record() {
    let w = World::new();
    let app = w.join_publishing("wallet").await;
    let id = app.app_id();
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_join_without_publishing_writes_nothing() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1);
    let publication = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    assert_eq!(publication, Publication::NotPublishing);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.record_writes(id), 0);
    assert!(w.published(id).is_none());
    // Nothing is owed in the store either.
    let ns = crate::store::client_namespace(&id);
    assert!(w.store.get(&ns, b"pending/publish").unwrap().is_none());
}

#[tokio::test]
async fn test_own_record_join_publish_failure_stays_owed_across_a_load() {
    let w = World::new();
    w.homeserver.fail_writes(1, false);
    let id = w.join_publishing("wallet").await.app_id();
    assert!(w.published(id).is_none());
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_adoption_keeps_publication_owed_for_the_newest_record() {
    use crate::app::state::key;

    let w = World::new();
    w.homeserver.fail_writes(1, false);
    let app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let first = app.record().clone();
    w.clock.advance_ms(1_000);
    let body = AppRecordBody::new(
        app.cert(),
        record_of(&app).body().accepts.clone(),
        w.clock.now_ms(),
    );
    let later = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    delivers(&w, &later);
    drop(app);

    // A directory read takes the later record before the failed publication is retried.
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.read_base_after_load().await.unwrap();
    assert_eq!(loaded.state.publication.accepted(), Some(later.signed()));
    assert!(loaded.state.publication.owed());
    assert_eq!(
        loaded
            .reader()
            .get::<SignedDoc>(key::PENDING_PUBLISH)
            .await
            .unwrap(),
        Some(first)
    );
    drop(loaded);

    let mut reopened = w.load_publishing_on(w.store.clone(), id).await;
    assert_eq!(reopened.state.publication.accepted(), Some(later.signed()));
    assert!(reopened.state.publication.owed());
    assert_eq!(
        reopened.publish_record().await.unwrap(),
        Publication::Published
    );
    assert_eq!(w.published(id), Some(bytes_of(later.signed())));
    assert!(!reopened.state.publication.owed());
    assert!(
        !reopened
            .reader()
            .exists(key::PENDING_PUBLISH)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_own_record_load_rejects_a_malformed_pending_publication() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let mut tx = app.tx().unwrap();
    tx.put(crate::app::state::key::PENDING_PUBLISH, &true)
        .unwrap();
    app.commit(tx).await.unwrap();
    let loaded = App::load(w.env(), w.protocol.clone(), publishing(), app.app_id()).await;
    assert!(matches!(
        loaded,
        Err(AppError::Store(crate::error::StoreError::Corrupt))
    ));
}

#[tokio::test]
async fn test_own_record_load_publishing_needs_a_writer() {
    let w = World::new();
    let id = w.join_publishing("wallet").await.app_id();
    let env = AppEnv {
        homeserver_writer: None,
        ..w.env()
    };
    let error = App::load(env, w.protocol.clone(), publishing(), id)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error}"
    );
    // Without publishing, it needs none.
    let env = AppEnv {
        homeserver_writer: None,
        ..w.env()
    };
    App::load(env, w.protocol.clone(), AppConfig::default(), id)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_own_record_publishing_needs_a_writer() {
    let w = World::new();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let env = AppEnv {
        homeserver_writer: None,
        ..w.env()
    };
    let error = App::join(env, w.protocol.clone(), publishing(), request)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error}"
    );
    assert_eq!(w.app_puts(), 0);
}

#[tokio::test]
async fn test_own_record_member_set_delivers_then_publishes() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let before = record_of(&app);
    w.clock.advance_ms(1_000);
    let expires = w.clock.now_ms() + 30 * pubky_dispatch_core::records::DAY_MS;
    let publication = app
        .set_protocol_member(
            PROTO,
            member(json!({ "endpoints": { "x": "y" } })),
            Some(expires),
        )
        .await
        .unwrap();
    assert_eq!(publication, Publication::Published);
    let after = record_of(&app);
    assert!(after.updated_at() > before.updated_at());
    assert_eq!(after.expires_at(), Some(expires));
    assert_eq!(
        after.body().protocol(PROTO),
        member(json!({ "endpoints": { "x": "y" } })).as_ref()
    );
    assert_eq!(after.body().accepts, before.body().accepts);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
    // Removing the member is a change too.
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, None, Some(expires))
        .await
        .unwrap();
    assert!(record_of(&app).body().protocol(PROTO).is_none());
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_offline_edit_is_delivered_on_receive() {
    let w = World::new();
    let (mut app, device) = join_on_device_clock(&w, w.protocol.clone()).await;
    let id = app.app_id();
    let before = app.record().clone();
    let edit = member(json!({ "a": 1 }));
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/".into(),
        after: 0,
    });
    let error = app
        .set_protocol_member(PROTO, edit.clone(), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        AppError::Transport(crate::error::TransportError::Connect(_))
    ));
    assert_eq!(app.record(), &before);
    assert_eq!(w.held(id), Some(before));

    let delivered = receive_after_reconnect(&w, &device, &mut app).await;
    assert_eq!(delivered.body().protocol(PROTO), edit.as_ref());
}

/// The service's clock as a device sees it, a minute fast once `fast` is set.
struct DeviceClock {
    service: Arc<TestClock>,
    fast: std::sync::atomic::AtomicBool,
}

impl crate::clock::Clock for DeviceClock {
    fn now_ms(&self) -> u64 {
        let fast = self.fast.load(std::sync::atomic::Ordering::SeqCst);
        self.service.now_ms() + if fast { 60_000 } else { 0 }
    }
}

/// `protocols` joined as the wallet on a device clock of its own.
async fn join_on_device_clock(
    w: &World,
    protocols: impl Into<crate::app::ProtocolSet>,
) -> (App, Arc<DeviceClock>) {
    let device = Arc::new(DeviceClock {
        service: w.clock.clone(),
        fast: false.into(),
    });
    let env = AppEnv {
        clock: device.clone(),
        ..w.env()
    };
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let app = App::join(env, protocols, publishing(), request)
        .await
        .unwrap();
    w.clock.advance_ms(1);
    (app, device)
}

/// The same run reads again once the service answers, its device clock now a minute
/// fast: the edit it saved is signed then, at the service's time.
async fn receive_after_reconnect(w: &World, device: &DeviceClock, app: &mut App) -> AppRecord {
    w.clock.advance_ms(120_000);
    let service = w.clock.now_ms();
    device.fast.store(true, std::sync::atomic::Ordering::SeqCst);
    let id = app.app_id();
    app.receive_known(None).await.unwrap();
    let delivered = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert_eq!(delivered.updated_at(), service);
    assert_eq!(w.published(id), Some(bytes_of(delivered.signed())));
    delivered
}

#[tokio::test]
async fn test_own_record_offline_renewal_is_delivered_on_receive() {
    let w = World::new();
    let (mut app, device) = join_on_device_clock(&w, w.protocol.clone()).await;
    let id = app.app_id();
    let before = app.record().clone();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    let error = app.renew_record(PROTO, None).await.unwrap_err();
    assert!(matches!(
        error,
        AppError::Transport(crate::error::TransportError::Connect(_))
    ));
    assert_eq!(app.record(), &before);
    assert_eq!(w.held(id), Some(before));

    let renewed = receive_after_reconnect(&w, &device, &mut app).await;
    assert_eq!(renewed.expires_at(), None);
}

#[tokio::test]
async fn test_own_record_offline_accepts_are_delivered_on_receive() {
    let w = World::new();
    let protocol = Arc::new(Narrowing::default());
    let (mut app, device) = join_on_device_clock(&w, protocol.clone()).await;
    let id = app.app_id();
    let before = app.record().clone();
    *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
    w.clock.advance_ms(60_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    let error = app.update_accepts().await.unwrap_err();
    assert!(matches!(
        error,
        AppError::Transport(crate::error::TransportError::Connect(_))
    ));
    assert_eq!(app.record(), &before);
    assert_eq!(w.held(id), Some(before));

    let delivered = receive_after_reconnect(&w, &device, &mut app).await;
    assert_eq!(delivered.body().accepts, ["sample.note"]);
}

/// A change of `accepts` one run saved, its time read failed, then undone by a load with
/// the earlier registration: the next read signs nothing of it, and the host is told.
#[tokio::test]
async fn test_own_record_saved_accepts_of_an_earlier_run_are_not_signed() {
    let w = World::new();
    let protocol = Arc::new(Narrowing::default());
    *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), publishing(), request)
        .await
        .unwrap();
    let id = app.app_id();
    let signed = app.record().clone();
    *protocol.only.lock().unwrap() = None;
    w.clock.advance_ms(60_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    app.update_accepts().await.unwrap_err();
    drop(app);

    *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
    let mut app = App::load(w.env(), protocol.clone(), publishing(), id)
        .await
        .unwrap();
    assert!(
        app.unacknowledged_events()
            .await
            .unwrap()
            .iter()
            .any(|e| matches!(
                e,
                AppEvent::RecordEditsHeld {
                    accepts_changed: true,
                    ..
                }
            ))
    );
    assert!(
        app.held_accepts()
            .await
            .unwrap()
            .is_some_and(|kinds| kinds.len() > 1)
    );
    app.receive(None).await.unwrap();
    assert_eq!(w.held(id), Some(signed));
    app.clear_held_accepts().await.unwrap();
    assert_eq!(app.held_accepts().await.unwrap(), None);
}

/// A wider `accepts` saved while time couldn't be read, then cancelled or still kept by
/// the store: a restore in place of a backup taken meanwhile holds it aside, told, so the
/// next read signs nothing of it.
#[tokio::test]
async fn test_own_record_restore_in_place_does_not_sign_an_earlier_accepts_change() {
    for cancelled in [true, false] {
        let w = World::new();
        let protocol = Arc::new(Narrowing::default());
        *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
        let request = w.approve(&app_keys("wallet"), &["sample-a"]);
        let mut app = App::join(w.env(), protocol.clone(), publishing(), request)
            .await
            .unwrap();
        let id = app.app_id();
        let signed = app.record().clone();
        *protocol.only.lock().unwrap() = None;
        w.clock.advance_ms(60_000);
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/feed".into(),
            after: 0,
        });
        app.update_accepts().await.unwrap_err();
        let backup = app.backup().await.unwrap();
        *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
        if cancelled {
            app.update_accepts().await.unwrap();
            assert_eq!(app.record(), &signed);
        }
        drop(app);

        let mut restored = App::restore(w.env(), protocol.clone(), publishing(), &backup)
            .await
            .unwrap();
        let told = restored
            .unacknowledged_events()
            .await
            .unwrap()
            .iter()
            .any(|e| {
                matches!(
                    e,
                    AppEvent::RecordEditsHeld {
                        accepts_changed: true,
                        ..
                    }
                )
            });
        assert!(told, "cancelled: {cancelled}");
        assert!(restored.held_accepts().await.unwrap().is_some());
        w.clock.advance_ms(60_000);
        restored.receive(None).await.unwrap();
        assert_eq!(w.held(id), Some(signed));
    }
}

/// The store holds one change of the accepted kinds aside and the backup carries another:
/// a restore in place keeps the store's, the later of the two.
#[tokio::test]
async fn test_own_record_restore_in_place_keeps_the_stores_held_accepts_over_the_backups() {
    let w = World::new();
    let protocol = Arc::new(Narrowing::default());
    let narrow = vec!["sample.note".to_string()];
    *protocol.only.lock().unwrap() = Some(narrow.clone());
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), publishing(), request)
        .await
        .unwrap();
    let id = app.app_id();
    let mut wider = None;
    let mut backup = None;
    // First every kind, which the backup carries; then the others alone, which the store
    // holds.
    for step in 0..2 {
        *protocol.only.lock().unwrap() = wider.clone();
        w.clock.advance_ms(60_000);
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/feed".into(),
            after: 0,
        });
        app.update_accepts().await.unwrap_err();
        if step == 0 {
            backup = Some(app.backup().await.unwrap());
        }
        drop(app);
        *protocol.only.lock().unwrap() = Some(narrow.clone());
        app = App::load(w.env(), protocol.clone(), publishing(), id)
            .await
            .unwrap();
        // The read of the base after the load, before the next edit (Dispatch spec 4.2).
        app.read_base_after_load().await.unwrap();
        let held = app.held_accepts().await.unwrap().unwrap();
        if step == 0 {
            assert!(held.len() > 1 && held[0] == narrow[0], "{held:?}");
            wider = Some(held[1..].to_vec());
        } else {
            assert_eq!(Some(held), wider);
        }
    }
    drop(app);
    let mut restored = App::restore(w.env(), protocol.clone(), publishing(), &backup.unwrap())
        .await
        .unwrap();
    assert_eq!(restored.held_accepts().await.unwrap(), wider);
}

/// An edit one run saved, its time read failed, belongs to that run: the next load holds
/// it aside, tells its protocol, and signs nothing; set again, it goes, and it is cleared.
#[tokio::test]
async fn test_own_record_offline_edit_of_an_earlier_run_is_held_aside_and_told() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let before = app.record().clone();
    let edit = member(json!({ "a": 1 }));
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/".into(),
        after: 0,
    });
    app.set_protocol_member(PROTO, edit.clone(), None)
        .await
        .unwrap_err();
    drop(app);
    w.clock.advance_ms(120_000);
    let mut app = App::load(w.env(), w.protocol.clone(), publishing(), id)
        .await
        .unwrap();
    let told: Vec<AppEvent> = app
        .unacknowledged_events()
        .await
        .unwrap()
        .into_iter()
        .filter(|e| matches!(e, AppEvent::RecordEditsHeld { .. }))
        .collect();
    assert!(
        matches!(&told[..], [AppEvent::RecordEditsHeld { protocols, accepts_changed: false, .. }] if protocols == &[PROTO.to_string()]),
        "{told:?}"
    );
    assert!(!app.protocol_record(PROTO).await.unwrap().pending);
    let aside = app.held_record_edit(PROTO).await.unwrap().unwrap();
    assert_eq!(aside.member, edit);
    app.receive(None).await.unwrap();
    assert_eq!(w.held(id), Some(before.clone()));
    assert_eq!(app.record(), &before);
    app.set_protocol_member(PROTO, aside.member, None)
        .await
        .unwrap();
    let held = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert_eq!(held.body().protocol(PROTO), edit.as_ref());
    app.clear_held_record_edit(PROTO).await.unwrap();
    assert_eq!(app.held_record_edit(PROTO).await.unwrap(), None);
}

#[tokio::test]
async fn test_own_record_refuses_a_deadline_before_held_service_time_without_saving() {
    let w = World::new();
    let hour = 3_600_000;
    w.clock.set_ms(START + 10 * hour);
    let mut app = w.join_publishing("wallet").await;
    let held = app.record().clone();
    assert_eq!(record_of(&app).updated_at(), START + 10 * hour);

    w.clock.set_ms(START + 12 * hour);
    app.receive(None).await.unwrap();
    assert_eq!(app.highest_service_time(), Some(START + 12 * hour));
    let before = app.protocol_record(PROTO).await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    let error = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), Some(START + 11 * hour))
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(ref reason)) if reason.contains(PROTO)),
        "{error}"
    );
    assert_eq!(app.protocol_record(PROTO).await.unwrap(), before);
    assert_eq!(app.record(), &held);
}

#[tokio::test]
async fn test_own_record_offline_expired_edit_is_dropped_before_sibling_delivery() {
    let w = World::new();
    let other = crate::testing::TestProtocol::new(ProtocolSpec {
        name: "tasks".into(),
        ..ProtocolSpec::default()
    });
    let protocols =
        crate::app::ProtocolSet::new(vec![w.protocol.clone(), Arc::new(other)]).unwrap();
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocols, publishing(), request)
        .await
        .unwrap();
    let id = app.app_id();
    let held = member(json!({ "a": 1 }));
    let lifetime = 300_000;
    app.set_protocol_member_with_lifetime(PROTO, held.clone(), Some(lifetime))
        .await
        .unwrap();
    let deadline = record_of(&app).updated_at() + 60_000;
    w.clock.advance_ms(120_000);
    let sibling = member(json!({ "b": 3 }));
    for (owner, edit, expiry) in [
        (PROTO, member(json!({ "a": 2 })), Some(deadline)),
        ("tasks", sibling.clone(), None),
    ] {
        w.dispatch.fail_next(Fault::Unreachable {
            path: "/feed".into(),
            after: 0,
        });
        assert!(matches!(
            app.set_protocol_member(owner, edit, expiry).await,
            Err(AppError::Transport(crate::error::TransportError::Connect(
                _
            )))
        ));
    }

    assert!(
        matches!(app.receive(None).await, Err(AppError::Refused(Refusal::Usage(reason))) if reason.contains(PROTO))
    );
    assert!(!app.protocol_record(PROTO).await.unwrap().pending);
    app.receive(None).await.unwrap();
    let delivered = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert_eq!(delivered.body().protocol(PROTO), held.as_ref());
    assert_eq!(delivered.body().protocol("tasks"), sibling.as_ref());
    assert_eq!(
        delivered.expires_at(),
        Some(delivered.updated_at() + lifetime)
    );
}

#[tokio::test]
async fn test_own_record_member_unchanged_signs_nothing() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let value = member(json!({ "a": 1 }));
    app.set_protocol_member(PROTO, value.clone(), None)
        .await
        .unwrap();
    let record = app.record().clone();
    let (puts, writes) = (w.app_puts(), w.record_writes(id));
    w.clock.advance_ms(1_000);
    let publication = app.set_protocol_member(PROTO, value, None).await.unwrap();
    assert_eq!(publication, Publication::Published);
    assert_eq!(app.record(), &record);
    assert_eq!((w.app_puts(), w.record_writes(id)), (puts, writes));
}

#[tokio::test]
async fn test_own_record_member_name_refused() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let record = app.record().clone();
    let puts = w.app_puts();
    for name in ["", "Upper", "_lead", "a:b", &"n".repeat(33)] {
        let error = app
            .set_protocol_member(name, member(json!({})), None)
            .await
            .unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{name}: {error}"
        );
    }
    assert_eq!(app.record(), &record);
    assert_eq!(w.app_puts(), puts);
}

#[tokio::test]
async fn test_own_record_member_the_dispatch_would_refuse_is_refused_before_it_is_kept() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let record = app.record().clone();
    let puts = w.app_puts();
    // Numbers outside the integer rule (Dispatch wire 1.1), and a record over the operation
    // cap (Dispatch wire 6.1).
    let huge = "x".repeat(pubky_dispatch_core::ops::MAX_OP_BYTES);
    for value in [
        json!({ "n": 1.5 }),
        json!({ "n": -1 }),
        json!({ "s": huge }),
    ] {
        let error = app
            .set_protocol_member(PROTO, member(value), None)
            .await
            .unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{error}"
        );
        assert_eq!(app.record(), &record);
    }
    assert_eq!(w.app_puts(), puts);
    // Nothing is owed: the next read delivers nothing.
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    assert_eq!(w.held(id), Some(record));
    let reloaded = w.load_publishing_on(w.store.clone(), id).await;
    assert_eq!(reloaded.record(), app.record());
}

#[tokio::test]
async fn test_own_record_renewal_signs_again_with_the_same_members() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let expires = w.clock.now_ms() + pubky_dispatch_core::records::DAY_MS;
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), Some(expires))
        .await
        .unwrap();
    let before = record_of(&app);
    w.clock.advance_ms(1_000);
    // The same expiry still renews: a new updated_at.
    app.renew_record(PROTO, Some(expires)).await.unwrap();
    let renewed = record_of(&app);
    assert!(renewed.updated_at() > before.updated_at());
    assert_eq!(renewed.body().protocols, before.body().protocols);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
    // A record that doesn't expire.
    w.clock.advance_ms(1);
    app.renew_record(PROTO, None).await.unwrap();
    assert_eq!(record_of(&app).expires_at(), None);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_renewal_time_fast_device_publishes_at_verified_time() {
    let w = World::new();
    let id = w.join_publishing("wallet").await.app_id();
    w.clock.advance_ms(60_000);
    let service = w.clock.now_ms();
    let tolerance = pubky_dispatch_core::records::CLOCK_TOLERANCE_MS;
    let env = AppEnv {
        clock: Arc::new(TestClock::new(pubky_dispatch_core::time::MAX_TIME_MS + 1)),
        ..w.env()
    };
    let mut app = App::load(env, w.protocol.clone(), publishing(), id)
        .await
        .unwrap();
    let held = record_of(&app);

    assert_eq!(
        app.renew_record(PROTO, None).await.unwrap(),
        Publication::Published
    );
    let record = record_of(&app);
    assert!(record.updated_at() > held.updated_at());
    assert_eq!(record.updated_at(), service);
    assert!(!record.is_ahead(service - tolerance));
    assert_eq!(w.published(id), Some(bytes_of(record.signed())));
}

#[tokio::test]
async fn test_renewal_time_future_record_advances_through_receive() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let mut body = record_of(&app).body().clone();
    let future = w.clock.now_ms() + 20 * 60_000;
    body.updated_at = future;
    let legacy = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    let mut tx = app.tx().unwrap();
    app.stage_own_record(&legacy, &mut tx).unwrap();
    app.commit(tx).await.unwrap();
    drop(app);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    app.publish_record().await.unwrap();

    app.renew_record(PROTO, None).await.unwrap();
    assert_eq!(record_of(&app).updated_at(), future + 1);

    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = store_renewal_unlisted(&w, &app);
    app.receive(None).await.unwrap();
    assert_eq!(app.kept_renewal(), Some(&renewed));
    list_renewal(&w, id, &old, &renewed);
    let report = app.receive(None).await.unwrap();
    assert!(!report.stopped);
    assert_eq!(app.cert(), &renewed);
    assert!(app.kept_renewal().is_none());
    assert_eq!(record_of(&app).updated_at(), future + 2);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_renewal_time_failed_read_keeps_the_signed_record() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let signed = app.record().clone();
    let puts = w.app_puts();
    let writes = w.record_writes(id);
    w.clock.advance_ms(60_000);
    w.dispatch.fail_next(Fault::Unanswered {
        path: "/feed".into(),
        after: 0,
    });

    assert_eq!(
        app.renew_record(PROTO, None).await.unwrap_err(),
        AppError::Transport(crate::error::TransportError::Timeout)
    );
    assert_eq!(app.record(), &signed);
    assert!(app.state.pending_record.is_none());
    assert_eq!(w.app_puts(), puts);
    assert_eq!(w.record_writes(id), writes);
    drop(app);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    assert_eq!(app.record(), &signed);
    assert!(app.state.pending_record.is_none());
    app.renew_record(PROTO, None).await.unwrap();
    assert_eq!(record_of(&app).updated_at(), w.clock.now_ms());
}

#[tokio::test]
async fn test_own_record_updated_at_later_than_the_held_one_on_a_clock_behind() {
    let w = World::new();
    let id = w.join_publishing("wallet").await.app_id();
    // The device's clock is a minute behind the one the record was made by: the record still
    // moves forward (Dispatch spec 4.2).
    let clock = Arc::new(crate::clock::TestClock::new(w.clock.now_ms() - 60_000));
    let env = AppEnv {
        clock: clock as Arc<dyn Clock>,
        ..w.env()
    };
    let mut app = App::load(env, w.protocol.clone(), publishing(), id)
        .await
        .unwrap();
    let before = record_of(&app);
    // Signed and kept before anything is sent: the Dispatch isn't reached.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.renew_record(PROTO, None).await.unwrap_err();
    assert_eq!(record_of(&app).updated_at(), before.updated_at() + 1);
    app.publish_record().await.unwrap();
    assert_eq!(record_of(&app).updated_at(), before.updated_at() + 1);
    assert_eq!(w.held(app.app_id()).as_ref(), Some(app.record()));
}

#[tokio::test]
async fn test_own_record_conflict_with_another_device_is_written_again_later() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    // Another device of the app delivered a record at the time this one is about to use.
    let mut other = AppRecordBody::new(app.cert(), Vec::new(), w.clock.now_ms());
    other.protocols.insert("calendar".into(), Map::new());
    let other = AppRecord::sign(&app_keys("wallet"), other).unwrap();
    delivers(&w, &other);
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    let mine = record_of(&app);
    assert_eq!(mine.updated_at(), other.updated_at() + 1);
    assert!(mine.body().protocol(PROTO).is_some());
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// Dispatch spec 4.2: the record is delivered with `app.put` before it is published, so a
/// refused delivery publishes nothing.
#[tokio::test]
async fn test_own_record_refused_delivery_publishes_nothing() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let published = w.published(id);
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::NotCurrent,
        current: json!({}),
    });
    let error = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotCurrent), "{error}");
    assert_ne!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), published);
    // The record stays kept, and the next read delivers and publishes it.
    app.receive(None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_lost_answer_is_settled_by_the_same_bytes() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let published = w.published(id);
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    // The Dispatch took it; the app doesn't know yet, so nothing is published.
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), published);
    let puts = w.app_puts();
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.receive(None).await.unwrap();
    // Sent again as it was: no second write at the Dispatch.
    assert_eq!(w.app_puts(), puts);
    assert_eq!(loaded.record(), app.record());
    assert_eq!(w.published(id), Some(bytes_of(loaded.record())));
}

#[tokio::test]
async fn test_own_record_unreachable_dispatch_keeps_the_record() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let held = w.held(id);
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    assert_eq!(w.held(id), held);
    let publication = app.publish_record().await.unwrap();
    assert_eq!(publication, Publication::Published);
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// Dispatch spec 4.2: a publication that failed is published again.
#[tokio::test]
async fn test_own_record_homeserver_failure_stays_owed() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let published = w.published(id);
    w.clock.advance_ms(1_000);
    w.homeserver.fail_writes(1, false);
    let publication = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    assert!(
        matches!(publication, Publication::Owed { .. }),
        "{publication:?}"
    );
    // The Dispatch holds the record either way.
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    // Meanwhile readers of the Homeserver see the earlier record, as published at join; a
    // reader of both copies takes the Dispatch's, its `updated_at` being later (Dispatch spec
    // 4.2).
    assert_eq!(w.published(id), published);
    let earlier: SignedDoc = serde_json::from_slice(&published.unwrap()).unwrap();
    let earlier = AppRecord::verify(&earlier, &w.alice.public()).unwrap();
    assert!(earlier.body().protocol(PROTO).is_none());
    assert!(earlier.updated_at() < record_of(&app).updated_at());
    // Owed across a load; the read publishes it and reports nothing failed.
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    let report = loaded.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(loaded.record())));
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::RecordPublishFailed { .. })),
        "{:?}",
        report.events
    );
    let writes = w.record_writes(id);
    loaded.receive(None).await.unwrap();
    assert_eq!(w.record_writes(id), writes);
}

#[tokio::test]
async fn test_own_record_homeserver_failure_at_a_read_doesnt_fail_it() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.homeserver.fail_writes(2, false);
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::RecordPublishFailed { .. })),
        "{:?}",
        report.events
    );
    assert_ne!(w.published(id), Some(bytes_of(app.record())));
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_homeserver_lost_answer_is_settled_by_the_copy() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.homeserver.fail_writes(1, true);
    let publication = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    assert!(matches!(publication, Publication::Owed { .. }));
    let writes = w.record_writes(id);
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
    // The copy read first is the record already: nothing more is written, and nothing is
    // owed from then on.
    assert_eq!(app.publish_record().await.unwrap(), Publication::Published);
    assert_eq!(w.record_writes(id), writes);
    assert!(!app.state.publication.owed());
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// The wallet joined on `w.store`, loaded again on a store that fails as `fault` says.
async fn on_faulty_store(w: &World, fault: StoreFault) -> (App, Arc<FaultStore>) {
    let id = w.join_publishing("wallet").await.app_id();
    let faulty = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        fault,
    ));
    let app = w
        .load_publishing_on(Arc::clone(&faulty) as Arc<dyn StateStore>, id)
        .await;
    assert_eq!(faulty.commits(), 0);
    w.clock.advance_ms(1_000);
    (app, faulty)
}

#[tokio::test]
async fn test_own_record_crash_before_the_record_is_kept_sends_nothing() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::FailBefore(1)).await;
    let id = app.app_id();
    let (held, published, puts) = (w.held(id), w.published(id), w.app_puts());
    let reads = w.dispatch.lock().feed_reads;
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    assert_eq!(w.dispatch.lock().feed_reads, reads);
    assert_eq!(w.app_puts(), puts);
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    assert_eq!(w.held(id), held);
    assert_eq!(loaded.record(), held.as_ref().unwrap());
    assert_eq!(w.published(id), published);
}

#[tokio::test]
async fn test_own_record_crash_after_the_record_is_kept_sends_it_on_load() {
    let w = World::new();
    // The unsigned edit is saved first, then the signed delivery batch.
    let (mut app, _) = on_faulty_store(&w, StoreFault::StopAfter(2)).await;
    let id = app.app_id();
    let (held, published) = (w.held(id), w.published(id));
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    // Kept, not sent.
    assert_eq!(w.held(id), held);
    assert_eq!(w.published(id), published);
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    assert!(record_of(&loaded).body().protocol(PROTO).is_some());
    loaded.receive(None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(loaded.record()));
    assert_eq!(w.published(id), Some(bytes_of(loaded.record())));
}

#[tokio::test]
async fn test_own_record_crash_before_the_answer_is_kept_publishes_after_the_resend() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::FailBefore(3)).await;
    let id = app.app_id();
    let published = w.published(id);
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    // The Dispatch holds it; the answer isn't kept, so nothing is published yet.
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert!(app.state.pending_record.is_some());
    assert_ne!(app.state.publication.accepted(), Some(app.record()));
    assert!(!app.state.publication.owed());
    assert_eq!(w.published(id), published);
    let puts = w.app_puts();
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts);
    assert_eq!(w.published(id), Some(bytes_of(loaded.record())));
}

#[tokio::test]
async fn test_own_record_crash_after_the_answer_is_kept_publishes_on_load() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::StopAfter(3)).await;
    let id = app.app_id();
    let published = w.published(id);
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    assert_eq!(w.published(id), published);
    let puts = w.app_puts();
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    assert!(loaded.state.pending_record.is_none());
    assert_eq!(loaded.state.publication.accepted(), Some(loaded.record()));
    assert!(loaded.state.publication.owed());
    loaded.receive(None).await.unwrap();
    // Nothing is delivered again: the store knows the Dispatch holds it.
    assert_eq!(w.app_puts(), puts);
    assert_eq!(w.published(id), Some(bytes_of(loaded.record())));
}

#[tokio::test]
async fn test_own_record_crash_after_publishing_is_settled_by_the_copy() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::FailBefore(4)).await;
    let id = app.app_id();
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
    let writes = w.record_writes(id);
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.receive(None).await.unwrap();
    // Owed across the crash; the copy read first is the record, so nothing is written.
    assert_eq!(w.record_writes(id), writes);
    assert!(!loaded.state.publication.owed());
    assert_eq!(w.published(id), Some(bytes_of(loaded.record())));
}

/// [`SampleProtocol`] whose `accepts` a test narrows.
#[derive(Default)]
struct Narrowing {
    sample: SampleProtocol,
    only: Mutex<Option<Vec<String>>>,
}

impl Protocol for Narrowing {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }
    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }
    fn check_scopes(&self, m: &Message, s: &AppCert, o: &AppCert) -> Result<(), String> {
        self.sample.check_scopes(m, s, o)
    }
    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.only
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.sample.accepts(cert))
    }
    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }
    fn resend_needed(&self, n: &ResendNeeded) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(n)
    }
    fn missed(&self, m: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(m)
    }
}

#[tokio::test]
async fn test_own_record_accepts_follow_the_protocol() {
    let w = World::new();
    let protocol = Arc::new(Narrowing::default());
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let mut app = App::join(w.env(), protocol.clone(), publishing(), request)
        .await
        .unwrap();
    let id = app.app_id();
    let record = app.record().clone();
    // Unchanged: nothing is signed.
    app.update_accepts().await.unwrap();
    assert_eq!(app.record(), &record);
    *protocol.only.lock().unwrap() = Some(vec!["sample.note".into()]);
    w.clock.advance_ms(1_000);
    app.update_accepts().await.unwrap();
    assert_eq!(
        record_of(&app).body().accepts,
        vec!["sample.note".to_owned()]
    );
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_changes_refused_once_left() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    let writes = w.record_writes(id);
    for error in [
        app.set_protocol_member(PROTO, member(json!({})), None)
            .await
            .unwrap_err(),
        app.renew_record(PROTO, None).await.unwrap_err(),
        app.publish_record().await.unwrap_err(),
        app.sign_protocol("sample/v1/grant", &[b"x"]).unwrap_err(),
    ] {
        assert!(matches!(error, AppError::Refused(Refusal::Left)), "{error}");
    }
    assert_eq!(w.record_writes(id), writes);
}

#[tokio::test]
async fn test_own_record_sign_protocol_verifies_under_its_label() {
    let w = World::new();
    let app = w.join("wallet").await;
    let fields: [&[u8]; 2] = [b"grantee", &[7; 32]];
    let sig = app.sign_protocol("sample/v1/grant", &fields).unwrap();
    let key = app.cert().signing_key();
    pubky_dispatch_core::sig::verify(&key, "sample/v1/grant", &fields, &sig).unwrap();
    // Under any other label, or other fields, it doesn't verify.
    assert!(pubky_dispatch_core::sig::verify(&key, "sample/v1/other", &fields, &sig).is_err());
    assert!(pubky_dispatch_core::sig::verify(&key, "sample/v1/grant", &fields[..1], &sig).is_err());
}

#[tokio::test]
async fn test_own_record_sign_protocol_refuses_a_dispatch_label() {
    let w = World::new();
    let app = w.join("wallet").await;
    for label in [
        labels::sig::APP_RECORD,
        labels::sig::MSG,
        labels::sig::OP,
        labels::sig::HTTP,
        labels::sig::RECEIVE_KEY,
        labels::sig::APP_REQUEST,
        "pubky-dispatch/v1/any-later-format",
        "pubky-dispatch/v2/app-record",
        "pubky-dispatch/v9/any",
        "pubky-dispatch/",
    ] {
        let error = app.sign_protocol(label, &[b"body"]).unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{label}: {error}"
        );
    }
}

#[tokio::test]
async fn test_own_record_sign_protocol_refuses_until_reload_after_unknown_commit() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::FailAfter(1)).await;
    assert!(matches!(
        app.set_multi_device(true).await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));
    let fields: [&[u8]; 2] = [b"grantee", &[7; 32]];
    let error = app.sign_protocol("sample/v1/grant", &fields).unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error}"
    );
    app.receive(None).await.unwrap();
    let sig = app.sign_protocol("sample/v1/grant", &fields).unwrap();
    let key = app.cert().signing_key();
    pubky_dispatch_core::sig::verify(&key, "sample/v1/grant", &fields, &sig).unwrap();
}

#[tokio::test]
async fn test_own_record_sign_protocol_stays_refused_after_an_unknown_commit_stored_a_stop() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::FailAfter(1)).await;
    assert!(matches!(
        app.raise_rollback(PROTO, "a rule").await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));
    assert!(matches!(
        app.sign_protocol("sample/v1/grant", &[b"x"]),
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert!(matches!(
        app.receive(None).await,
        Err(AppError::Refused(Refusal::Stopped))
    ));
    assert_eq!(
        app.sign_protocol("sample/v1/grant", &[b"x"]),
        Err(AppError::Refused(Refusal::Stopped))
    );
}

#[tokio::test]
async fn test_own_record_renewed_certificate_is_republished() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let me = app.app_id();
    let old = app.cert().clone();
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms() + 1000,
        &["sample-a"],
    );
    w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: me,
            cert: renewed.signed().clone(),
        })
        .unwrap();
    list_renewal(&w, me, &old, &renewed);
    // The Homeserver fails at the read's tries, at the delivery and after the feed: the
    // record carrying the new certificate is delivered, and published at the next read
    // (Dispatch spec 3.2 step 3).
    w.homeserver.fail_writes(2, false);
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
    assert_eq!(w.held(me).as_ref(), Some(app.record()));
    assert_ne!(w.published(me), Some(bytes_of(app.record())));
    app.receive(None).await.unwrap();
    let published: SignedDoc = serde_json::from_slice(&w.published(me).unwrap()).unwrap();
    assert_eq!(&published, app.record());
    let record = AppRecord::verify(&published, &w.alice.public()).unwrap();
    assert_eq!(record.cert().hash(), renewed.hash());
}

/// Dispatch spec 4.2: the newest record the Dispatch accepted is the one published. A first
/// record whose publication failed is never written over a later one.
#[tokio::test]
async fn test_own_record_failed_publication_never_puts_an_older_record_over_a_newer() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    w.homeserver.fail_writes(1, false);
    let first = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    assert!(matches!(first, Publication::Owed { .. }));
    let r1 = app.record().clone();
    w.clock.advance_ms(1_000);
    let second = app
        .set_protocol_member(PROTO, member(json!({ "a": 2 })), None)
        .await
        .unwrap();
    assert_eq!(second, Publication::Published);
    let r2 = app.record().clone();
    assert_ne!(r1, r2);
    assert_eq!(w.published(id), Some(bytes_of(&r2)));
    // Later reads and publications keep the newer one.
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    app.receive(None).await.unwrap();
    app.publish_record().await.unwrap();
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(&r2)));
}

/// Dispatch spec 4.2: a Homeserver copy that differs from the newest record the Dispatch
/// accepted is replaced by it, at the read after the copy's check is due, or at once on
/// `publish_record`.
#[tokio::test]
async fn test_own_record_copy_that_differs_is_replaced_by_the_newest_accepted() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let path = app_record_path(&id);
    app.receive(None).await.unwrap();
    w.homeserver
        .put(w.alice.public(), &path, b"not a record".to_vec());
    // Checked at most once per PUBLISHED_CHECK_MS while nothing is owed.
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(b"not a record".to_vec()));
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
    // Gone from the Homeserver: written again on publish_record.
    w.homeserver.remove(w.alice.public(), &path);
    assert_eq!(app.publish_record().await.unwrap(), Publication::Published);
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// Dispatch spec 4.2, 12.3: a publishing app leaves in two steps, deleting its Homeserver
/// record and then calling `leave`; nothing is published from the commit that starts the
/// leave on, across a restart between the two.
#[tokio::test]
async fn test_own_record_leave_deletes_the_record_and_publishes_nothing_after() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    assert!(w.published(id).is_some());
    w.dispatch.fail_next(Fault::Unreachable {
        path: "leave".into(),
        after: 0,
    });
    app.leave(LeaveMode::TwoStep).await.unwrap_err();
    assert!(w.published(id).is_none());
    let writes = w.record_writes(id);
    drop(app);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    app.receive(None).await.unwrap_err();
    app.publish_record().await.unwrap_err();
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    app.receive(None).await.unwrap_err();
    assert!(w.published(id).is_none());
    assert_eq!(w.record_writes(id), writes);
    // The leave goes on, and still publishes nothing.
    app.leave(LeaveMode::TwoStep).await.unwrap();
    assert!(w.published(id).is_none());
    assert_eq!(w.record_writes(id), writes);
}

/// Dispatch spec 4.2: a Homeserver copy with a later `updated_at` is never written over, as
/// after a restore from a backup older than the record published since.
#[tokio::test]
async fn test_own_record_restore_from_an_older_backup_never_rolls_the_copy_back() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    let backup = app.backup().await.unwrap();
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    let newer = app.record().clone();
    assert_eq!(w.published(id), Some(bytes_of(&newer)));
    drop(app);
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        &backup,
    )
    .await
    .unwrap();
    assert_ne!(restored.record(), &newer);
    // Nothing of the backup's is published before the first read, which takes the newer
    // record the Dispatch holds: the copy is that one already.
    refused_before_read(&mut restored).await;
    assert_eq!(w.published(id), Some(bytes_of(&newer)));
    restored.receive(None).await.unwrap();
    assert_eq!(restored.record(), &newer);
    assert_eq!(
        restored.publish_record().await.unwrap(),
        Publication::Published
    );
    assert_eq!(w.published(id), Some(bytes_of(&newer)));
}

#[tokio::test]
async fn test_own_record_later_publication_is_checked_for_the_accepted_record() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let accepted = app.record().clone();
    w.clock.advance_ms(1_000);
    let keys = app_keys("wallet");
    let renewed = cert_for(&w.alice, &keys, w.clock.now_ms(), &["sample-a"]);
    let body = AppRecordBody::new(&renewed, w.protocol.accepts(&renewed), w.clock.now_ms());
    let later = AppRecord::sign(&keys, body).unwrap();
    w.homeserver.put(
        w.alice.public(),
        &app_record_path(&app.app_id()),
        bytes_of(later.signed()),
    );
    assert_eq!(app.publish_record().await.unwrap(), Publication::Superseded);
    assert_eq!(app.update_accepts().await.unwrap(), Publication::Superseded);
    assert_eq!(app.record(), &accepted);
    assert_eq!(w.published(app.app_id()), Some(bytes_of(later.signed())));
}

#[tokio::test]
async fn test_own_record_publish_samples_clock_after_homeserver_get() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let keys = app_keys("wallet");
    let cert = app.cert().clone();
    let updated_at = w
        .clock
        .now_ms()
        .saturating_add(pubky_dispatch_core::records::CLOCK_TOLERANCE_MS)
        .saturating_add(100);
    let body = AppRecordBody::new(&cert, w.protocol.accepts(&cert), updated_at);
    let newer = AppRecord::sign(&keys, body).unwrap();
    let newer_bytes = bytes_of(newer.signed());
    w.homeserver
        .put(w.alice.public(), &app_record_path(&id), newer_bytes.clone());
    w.homeserver
        .slow_reads(w.alice.public(), Arc::clone(&w.clock), 200);
    let writes_before = w.record_writes(id);

    assert_eq!(app.publish_record().await.unwrap(), Publication::Superseded);
    assert_eq!(w.record_writes(id), writes_before);
    assert_eq!(w.published(id), Some(newer_bytes));
}

/// An immediate leave goes on when the delete fails, reporting it; a two-step leave waits
/// for the delete, and calls `leave` once it is made (Dispatch spec 12.3).
#[tokio::test]
async fn test_own_record_only_a_two_step_leave_waits_for_the_delete() {
    let w = World::new();
    let mut two_step = w.join_publishing("wallet").await;
    let id = two_step.app_id();
    w.homeserver.set_down(true);
    let error = two_step.leave(LeaveMode::TwoStep).await.unwrap_err();
    assert!(matches!(error, AppError::Transport(_)), "{error:?}");
    assert!(!w.dispatch.app(&id).departed);
    w.homeserver.set_down(false);
    two_step.leave(LeaveMode::TwoStep).await.unwrap();
    assert!(w.dispatch.app(&id).departed);
    assert!(w.published(id).is_none());

    let mut immediate = w.join_publishing("phone").await;
    let id = immediate.app_id();
    w.homeserver.set_down(true);
    immediate
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(w.dispatch.app(&id).departed);
    assert!(
        immediate
            .take_events()
            .iter()
            .any(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
    );
}

/// The wallet left behind: a copy restored elsewhere took the renewed certificate, registered
/// a key and published its record under it. The left one's App ID, when its certificate
/// expires, and what the other copy published.
async fn left_behind_a_renewal(w: &World) -> ([u8; 16], u64, Vec<u8>) {
    let mut old = w.join_publishing("wallet").await;
    let me = old.app_id();
    old.receive_known(None).await.unwrap();
    let expires = old.cert().expires_at();
    let backup = old.backup().await.unwrap();
    w.clock.advance_ms(200 * 24 * 3_600_000);
    super::flows::renew_listed(w, &old);
    drop(old);
    let mut other = restored_publishing(w, &backup).await;
    for _ in 0..2 {
        other.receive_known(None).await.unwrap();
    }
    other.rotate().await.unwrap();
    assert!(other.cert().expires_at() > expires);
    let published = w.published(me).unwrap();
    assert_eq!(published, bytes_of(other.record()));
    (me, expires, published)
}

/// Dispatch spec 3.6, 12.3: a copy left behind learns of its pause from the leave itself, and
/// the next immediate leave ends on its device: neither the other copy's app nor its record
/// is touched.
#[tokio::test]
async fn test_own_record_leave_of_a_paused_app_ends_on_its_device() {
    let w = World::new();
    let (me, expires, published) = left_behind_a_renewal(&w).await;
    // The service judges the renewed certificate it holds, not the one this copy still has.
    w.clock.set_ms(expires + 1);
    let transport = w.dispatch.transport();
    let env = w
        .signer
        .env_with(w.store.clone() as Arc<dyn StateStore>, transport.clone());
    let mut app = App::load(env, w.protocol.clone(), publishing(), me)
        .await
        .unwrap();
    let now = LeaveMode::Immediate(UserConfirmed::new());
    for mode in [now, LeaveMode::TwoStep] {
        let refused = app.leave(mode).await;
        assert_eq!(refused, Err(AppError::Refused(Refusal::Paused)));
    }
    let requests = transport.requests().len();
    assert_eq!(app.leave(now).await.unwrap(), LeaveReport::EndedHere);
    assert_eq!(app.leave(now).await.unwrap(), LeaveReport::EndedHere);
    assert_eq!(transport.requests().len(), requests);
    assert!(app.receive_key_numbers().is_empty());
    assert_eq!(app.finish_leave().await.unwrap(), LeaveReport::EndedHere);
    drop(app);
    let loaded = App::load(w.env(), w.protocol.clone(), publishing(), me).await;
    assert!(matches!(
        loaded.map(|_| ()),
        Err(AppError::Refused(Refusal::Left))
    ));
    assert!(!w.dispatch.app(&me).departed);
    assert_eq!(w.published(me), Some(published));
}

/// Dispatch spec 12.3: a service that shows the app no entry and refuses its leave, for an
/// expired certificate or because it isn't current, doesn't keep it from leaving, with
/// either mode. A record under a certificate that isn't its own stays.
#[tokio::test]
async fn test_own_record_leave_the_service_refuses_keeps_another_copys_record() {
    let now = LeaveMode::Immediate(UserConfirmed::new());
    for code in [ErrorCode::CertExpired, ErrorCode::NotCurrent] {
        for mode in [now, LeaveMode::TwoStep] {
            let w = World::new();
            let (me, _, published) = left_behind_a_renewal(&w).await;
            let mut app = w.load_publishing_on(w.store.clone(), me).await;
            for path in ["directory", "leave"] {
                w.dispatch.fail_next(Fault::Error {
                    path: path.into(),
                    code,
                    current: json!(null),
                });
            }
            assert_eq!(app.leave(mode).await.unwrap(), LeaveReport::EndedHere);
            assert!(app.receive_key_numbers().is_empty(), "{code:?} {mode:?}");
            assert_eq!(w.published(me), Some(published));
        }
    }
}

/// An app that is the only copy deletes its record and its keys, also with an expired
/// certificate, which the service refuses the leave for.
#[tokio::test]
async fn test_own_record_leave_with_an_expired_certificate_deletes_the_own_record() {
    let w = World::new();
    let app = w.join_publishing("wallet").await;
    let me = app.app_id();
    w.clock.set_ms(app.cert().expires_at() + 1);
    drop(app);
    let mut app = w.load_publishing_on(w.store.clone(), me).await;
    let report = app
        .leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert_eq!(report, LeaveReport::EndedHere);
    assert_eq!(w.published(me), None);
    assert!(app.receive_key_numbers().is_empty());
}

/// Dispatch spec 4.2: after a load, a copy whose service shows it no entry of its own, for
/// its expired certificate or because it isn't current, writes no record back.
#[tokio::test]
async fn test_own_record_not_written_back_while_the_app_is_not_shown_current() {
    for code in [ErrorCode::CertExpired, ErrorCode::NotCurrent] {
        let w = World::new();
        let mut app = w.join_publishing("wallet").await;
        let me = app.app_id();
        app.receive(None).await.unwrap();
        drop(app);
        w.homeserver.remove(w.alice.public(), &app_record_path(&me));
        let writes = w.record_writes(me);
        let mut app = w.load_publishing_on(w.store.clone(), me).await;
        w.dispatch.fail_next(Fault::Error {
            path: "directory".into(),
            code,
            current: json!(null),
        });
        let outcome = app.publish_owed(true, false).await.unwrap();
        assert_eq!(outcome, Publication::AwaitingRead, "{code:?}");
        assert_eq!(w.record_writes(me), writes);
        // It stays owed, and goes once the service shows the app.
        app.receive(None).await.unwrap();
        assert_eq!(w.published(me), Some(bytes_of(app.record())));
    }
}

/// Dispatch spec 3.6, 4.2: a copy under a renewed certificate the app doesn't hold is never
/// written over, however old it says it is.
#[tokio::test]
async fn test_own_record_under_a_renewed_certificate_is_never_written_over() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let keys = app_keys("wallet");
    let renewed = cert_for(&w.alice, &keys, w.clock.now_ms(), &["sample-a"]);
    let at = record_of(&app).updated_at() - 1;
    let body = AppRecordBody::new(&renewed, w.protocol.accepts(&renewed), at);
    let other = bytes_of(AppRecord::sign(&keys, body).unwrap().signed());
    w.homeserver.put(
        w.alice.public(),
        &app_record_path(&app.app_id()),
        other.clone(),
    );
    assert_eq!(app.publish_record().await.unwrap(), Publication::Superseded);
    assert_eq!(w.published(app.app_id()), Some(other));
}

/// The wallet restored on a store of its own from `backup`.
/// After a restore nothing is published before the first read: the call says to read.
/// The points every record signature passes, and the one every publication passes,
/// refuse before the first read after a restore, whatever leads to them, and go on after
/// it.
#[tokio::test]
async fn test_own_record_signing_and_publication_points_wait_for_the_read_after_a_restore() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    app.receive(None).await.unwrap();
    let id = app.app_id();
    let backup = app.backup().await.unwrap();
    drop(app);
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    let writes = w.record_writes(id);
    let mut restored = restored_publishing(&w, &backup).await;
    let body = |app: &App| {
        crate::app::next_body::NextBody::held(&app.state.record, &app.state.meta.identity).unwrap()
    };
    let next = record_of(&restored).updated_at() + 1;

    assert_eq!(
        restored.publish_owed(true, true).await.unwrap(),
        Publication::AwaitingRead
    );
    assert_eq!(w.record_writes(id), writes);
    assert_eq!(w.published(id), None);
    let refused = restored.sign_record_at(body(&restored), &Default::default(), next);
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(how))) if how.contains("receive")),
        "{refused:?}"
    );
    // The other point a record is signed at, a renewal's record built on the one held.
    let cert = restored.cert().clone();
    let judged = restored.judge_for_cert(&cert, next, None).await;
    assert!(
        matches!(&judged, Err(AppError::Refused(Refusal::NotNow(how))) if how.contains("receive")),
        "{}",
        judged.is_ok()
    );

    restored.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(restored.record())));
    restored
        .sign_record_at(body(&restored), &Default::default(), next)
        .unwrap();
}

async fn refused_before_read(app: &mut App) {
    let refused = app.publish_record().await;
    assert!(
        matches!(&refused, Err(AppError::Refused(Refusal::NotNow(how))) if how.contains("receive")),
        "{refused:?}"
    );
}

async fn restored_publishing(w: &World, backup: &crate::app::AppBackup) -> App {
    App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        publishing(),
        backup,
    )
    .await
    .unwrap()
}

/// Dispatch spec 4.2: a backup taken while a record's `app.put` was refused carries the
/// accepted record apart. Repair waits for the newer local choice, never publishing
/// refused bytes. The protocol's next change delivers the record held again, signed
/// anew, and publishes it once the Dispatch accepts it.
#[tokio::test]
async fn test_own_record_restore_never_publishes_a_record_the_dispatch_refused() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let accepted = w.held(id);
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::NotCurrent,
        current: json!({}),
    });
    app.set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    let refused = app.record().clone();
    let backup = app.backup().await.unwrap();
    drop(app);
    let mut restored = restored_publishing(&w, &backup).await;
    assert_eq!(restored.record(), &refused);
    restored.receive(None).await.unwrap();
    assert_eq!(
        restored.publish_record().await.unwrap(),
        Publication::AwaitingRecord
    );
    assert_eq!(w.held(id), accepted);
    assert_eq!(w.published(id), accepted.as_ref().map(bytes_of));
    // The protocol sets its member again: signed anew, delivered, then published.
    w.clock.advance_ms(1_000);
    restored
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap();
    assert_ne!(restored.record(), &refused);
    assert_eq!(
        record_of(&restored).body().protocol(PROTO),
        member(json!({ "a": 1 })).as_ref()
    );
    assert_eq!(w.held(id).as_ref(), Some(restored.record()));
    assert_eq!(w.published(id), Some(bytes_of(restored.record())));
}

/// As above, the `app.put` never answered when the backup was taken: a restored read
/// neither repairs the older accepted record nor publishes the unaccepted one held.
#[tokio::test]
async fn test_own_record_restore_never_publishes_a_record_never_delivered() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let accepted = w.held(id);
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    let undelivered = app.record().clone();
    let backup = app.backup().await.unwrap();
    drop(app);
    let mut restored = restored_publishing(&w, &backup).await;
    restored.receive(None).await.unwrap();
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    restored.receive(None).await.unwrap();
    assert_eq!(w.held(id), accepted);
    assert_ne!(w.published(id), Some(bytes_of(&undelivered)));
    assert!(w.published(id).is_none());
}

/// A backup carrying no accepted record publishes nothing once restored, until the Dispatch
/// accepts one of the app's.
#[tokio::test]
async fn test_own_record_restore_without_an_accepted_record_publishes_once_the_dispatch_shows_it() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let mut backup = serde_json::to_value(app.backup().await.unwrap()).unwrap();
    backup.as_object_mut().unwrap().remove("accepted").unwrap();
    let backup: crate::app::AppBackup = serde_json::from_value(backup).unwrap();
    drop(app);
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    let mut restored = restored_publishing(&w, &backup).await;
    refused_before_read(&mut restored).await;
    assert!(w.published(id).is_none());
    // The read finds the Dispatch holding that very record: its acceptance is established,
    // and it is published.
    restored.receive(None).await.unwrap();
    assert_eq!(
        restored.publish_record().await.unwrap(),
        Publication::Published
    );
    assert_eq!(w.published(id), Some(bytes_of(restored.record())));
}

/// Dispatch spec 4.2: a restore of an app that publishes needs a Homeserver writer, as a join
/// and a load do; nothing is written without one.
#[tokio::test]
async fn test_own_record_restore_publishing_needs_a_writer() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let backup = app.backup().await.unwrap();
    drop(app);
    let env = AppEnv {
        homeserver_writer: None,
        ..w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>)
    };
    let error = App::restore(env, w.protocol.clone(), publishing(), &backup)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error}"
    );
}

/// A `409 conflict` naming no record is a refusal: nothing is noted or published, and the
/// record goes again at the next read.
#[tokio::test]
async fn test_own_record_conflict_naming_no_record_publishes_nothing() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let accepted = w.held(id);
    let published = w.published(id);
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    let error = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict), "{error}");
    assert_eq!(w.held(id), accepted);
    assert_eq!(w.published(id), published);
    assert!(!app.state.publication.owed());
    assert_ne!(app.state.publication.accepted(), Some(app.record()));
    app.receive(None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// A re-send whose first send the Dispatch applied, answered `409 conflict` naming no record,
/// as a batch held without its proofs is (Dispatch wire 6.4 step 5): the Dispatch's directory
/// shows it holds the record, so it is delivered and published.
#[tokio::test]
async fn test_own_record_conflict_on_a_resend_the_dispatch_holds_is_delivered() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    assert_eq!(w.held(id).as_ref(), Some(app.record()));
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    assert_eq!(app.publish_record().await.unwrap(), Publication::Published);
    assert_eq!(app.state.publication.accepted(), Some(app.record()));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// Nothing owed and the check's read failing: nothing failed is reported, and the next read
/// checks the copy again.
#[tokio::test]
async fn test_own_record_check_that_cant_read_owes_nothing() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.homeserver.set_down(true);
    let publication = app.publish_record().await.unwrap();
    assert!(
        matches!(publication, Publication::Unchecked { .. }),
        "{publication:?}"
    );
    assert!(!app.state.publication.owed());
    assert!(
        !app.take_events()
            .iter()
            .any(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
    );
    w.homeserver.set_down(false);
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// A check that finds the copy missing and fails to write it back owes the publication:
/// the next read writes it, without waiting out the check's interval.
#[tokio::test]
async fn test_own_record_failed_repair_goes_again_at_the_next_read() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    w.homeserver.fail_writes(1, false);
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::RecordPublishFailed { .. })),
        "{:?}",
        report.events
    );
    assert!(w.published(id).is_none());
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// Dispatch spec 4.2, 12.3: an app whose devices share its keys writes a missing copy back
/// only in a read, after its feed. So when one device leaves, deleting the record, another
/// device's read sees the departure in its feed first, and writes nothing.
#[tokio::test]
async fn test_own_record_other_device_never_writes_back_a_record_deleted_to_leave() {
    let w = World::new();
    let mut a = w.join_publishing("wallet").await;
    let id = a.app_id();
    let path = app_record_path(&id);
    a.set_multi_device(true).await.unwrap();
    let backup = a.backup().await.unwrap();
    let mut b = restored_publishing(&w, &backup).await;
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    // A missing copy waits for a read, and the read writes it back after its feed.
    w.homeserver.remove(w.alice.public(), &path);
    assert_eq!(a.publish_record().await.unwrap(), Publication::AwaitingRead);
    assert!(w.published(id).is_none());
    a.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(a.record())));
    // B leaves: A's next read, its check due, writes nothing back.
    b.leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(w.published(id).is_none());
    let writes = w.record_writes(id);
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    let _ = a.receive(None).await;
    assert!(w.published(id).is_none());
    assert_eq!(w.record_writes(id), writes);
}

/// Dispatch spec 12.3: the leave's state is committed before the Homeserver record is
/// deleted. A store that stops at that commit leaves the record published and the app
/// current; the load after goes on with the whole leave.
#[tokio::test]
async fn test_own_record_crash_before_the_leave_is_kept_deletes_nothing() {
    let w = World::new();
    let (mut app, _) = on_faulty_store(&w, StoreFault::StopBefore(1)).await;
    let id = app.app_id();
    let published = w.published(id);
    assert!(published.is_some());
    app.leave(LeaveMode::TwoStep).await.unwrap_err();
    assert_eq!(w.published(id), published);
    assert!(!w.dispatch.app(&id).departed);
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    loaded.leave(LeaveMode::TwoStep).await.unwrap();
    assert!(w.published(id).is_none());
    assert!(w.dispatch.app(&id).departed);
}

/// Dispatch spec 4.2: the kept record goes to the Dispatch at the start of a read, before the
/// feed, so a read whose feed fails still delivers it.
#[tokio::test]
async fn test_own_record_kept_record_goes_before_the_feed() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    let kept = app.record().clone();
    assert_ne!(w.held(id).as_ref(), Some(&kept));
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    app.receive(None).await.unwrap_err();
    assert_eq!(w.held(id).as_ref(), Some(&kept));
    assert!(app.state.pending_record.is_none());
}

/// Dispatch spec 4.2: a read publishes a record it delivers before its feed right away, the
/// Dispatch's acceptance showing the app current, also when the read then fails.
#[tokio::test]
async fn test_own_record_read_publishes_the_record_it_delivers_before_the_feed() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    let kept = app.record().clone();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    app.receive(None).await.unwrap_err();
    assert_eq!(w.held(id).as_ref(), Some(&kept));
    assert_eq!(w.published(id), Some(bytes_of(&kept)));
}

/// Dispatch spec 4.2, wire 6.4 step 5: the Dispatch applied the kept record, its answer lost,
/// and another device of the app put a later one. Once the Dispatch forgets the batch's
/// proofs, the re-send gets `409 conflict` naming no record, and the directory shows the
/// later record: the kept one is superseded. It is dropped, and the later record, which
/// carries the certificate the app presents, taken as the accepted record and the one the
/// app presents; nothing is published or signed again over it, and the reads go on.
#[tokio::test]
async fn test_own_record_conflict_on_a_resend_a_later_record_superseded_is_dropped() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    let kept = app.record().clone();
    assert_eq!(w.held(id).as_ref(), Some(&kept));
    // Another device of the app puts a later record, and publishes it.
    w.clock.advance_ms(1_000);
    let mut later = AppRecordBody::new(app.cert(), Vec::new(), w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.homeserver.put(
        w.alice.public(),
        &app_record_path(&id),
        bytes_of(later.signed()),
    );
    // This device stays offline until the Dispatch forgets the batch's proofs.
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    let puts = w.app_puts();
    app.receive(None).await.unwrap();
    assert!(app.state.pending_record.is_none());
    assert_eq!(app.state.publication.accepted(), Some(later.signed()));
    assert_eq!(app.record(), later.signed());
    assert_eq!(w.app_puts(), puts, "signed again over the later record");
    assert_eq!(w.held(id).as_ref(), Some(later.signed()));
    assert_eq!(w.published(id), Some(bytes_of(later.signed())));
    app.receive(None).await.unwrap();
    // The next change carries the other device's calendar member forward.
    w.clock.advance_ms(1_000);
    app.set_protocol_member(PROTO, member(json!({ "b": 2 })), None)
        .await
        .unwrap();
    let held = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert!(held.body().protocol("calendar").is_some());
    assert_eq!(
        held.body().protocol(PROTO),
        member(json!({ "b": 2 })).as_ref()
    );
    assert!(held.updated_at() > later.updated_at());
}

/// Dispatch spec 4.2: a read publishes only once its feed shows the app current, so an app
/// revoked while offline, whose record the signer's clean-up deleted, writes nothing back.
#[tokio::test]
async fn test_own_record_revoked_app_writes_no_copy_back() {
    use pubky_dispatch_core::records::RemovedApp;
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    w.dispatch.revoke(id).unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != id);
        body.removed.push(RemovedApp {
            app_id: id,
            distrust_from: START,
        });
    });
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    let outcome = app.receive(None).await;
    assert!(
        w.published(id).is_none(),
        "a revoked app wrote its record back: {outcome:?}"
    );
}

/// Dispatch spec 12.3: a delete that fails holds back no immediate leave, also one asked for
/// after a two-step leave whose delete failed.
#[tokio::test]
async fn test_own_record_immediate_leave_after_a_failed_two_step_one_goes_ahead() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.homeserver.set_down(true);
    app.leave(LeaveMode::TwoStep).await.unwrap_err();
    assert!(!w.dispatch.app(&id).departed);
    app.leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(w.dispatch.app(&id).departed);
    assert!(
        app.take_events()
            .iter()
            .any(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
    );
}

/// An app whose devices share its keys owes a missing copy's write-back to its next read.
/// When owing it fails to commit, the check that found the copy missing counts for
/// nothing: the next healthy read writes the copy back at once, without waiting out
/// [`PUBLISHED_CHECK_MS`] (Dispatch spec 4.2).
#[tokio::test]
async fn test_own_record_failed_save_of_an_owed_write_back_doesnt_delay_it() {
    let w = World::new();
    let id = w.join_publishing("wallet").await.app_id();
    let faulty = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut app = w
        .load_publishing_on(Arc::clone(&faulty) as Arc<dyn StateStore>, id)
        .await;
    app.set_multi_device(true).await.unwrap();
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    faulty.fail_put_once(b"pending/publish");
    let error = app.publish_record().await.unwrap_err();
    assert!(matches!(error, AppError::Store(_)), "{error:?}");
    assert!(w.published(id).is_none());
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// An app whose devices share its keys holds a kept record; another device
/// leaves, deleting the Homeserver copy. The kept record's `app.put` at the read's start is
/// refused, so the read's own publication never writes the copy back.
#[tokio::test]
async fn test_own_record_kept_record_after_another_device_left_writes_nothing_back() {
    let w = World::new();
    let mut a = w.join_publishing("wallet").await;
    let id = a.app_id();
    a.set_multi_device(true).await.unwrap();
    let backup = a.backup().await.unwrap();
    let mut b = restored_publishing(&w, &backup).await;
    b.receive(None).await.unwrap();
    a.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut a).await.unwrap_err();
    assert!(a.state.pending_record.is_some());
    b.leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap();
    assert!(w.published(id).is_none());
    let writes = w.record_writes(id);
    w.clock.advance_ms(PUBLISHED_CHECK_MS);
    let outcome = a.receive(None).await;
    assert!(w.published(id).is_none(), "{outcome:?}");
    assert_eq!(w.record_writes(id), writes);
}

/// After a kept record is dropped as superseded, a record call that changes
/// nothing must not sign the superseded body again over the later record.
#[tokio::test]
async fn test_own_record_superseded_drop_then_unchanged_call_signs_nothing() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    w.clock.advance_ms(1_000);
    let accepts = record_of(&app).body().accepts.clone();
    let mut later = AppRecordBody::new(app.cert(), accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    app.receive(None).await.unwrap();
    assert!(app.state.pending_record.is_none());
    let puts = w.app_puts();
    app.update_accepts().await.unwrap();
    let held = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert_eq!(
        w.app_puts(),
        puts,
        "an unchanged call signed again: the Dispatch now holds protocols {:?}",
        held.body().protocols.keys().collect::<Vec<_>>()
    );
}

/// The drop of a superseded kept record is in the store, so a load after it
/// sends nothing again.
#[tokio::test]
async fn test_own_record_superseded_drop_holds_across_a_load() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    w.clock.advance_ms(1_000);
    let later = AppRecordBody::new(app.cert(), Vec::new(), w.clock.now_ms());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    app.receive(None).await.unwrap();
    drop(app);
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    assert!(loaded.state.pending_record.is_none());
    loaded.receive(None).await.unwrap();
    assert_eq!(w.held(id).as_ref(), Some(later.signed()));
}

/// A `409` naming no record, with a directory that lists no record of the app,
/// is a refusal: the kept record stays, nothing is noted or published.
#[tokio::test]
async fn test_own_record_conflict_naming_no_record_with_no_directory_entry_keeps_it() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let accepted = app.state.publication.accepted().cloned();
    let published = w.published(id);
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([]),
    });
    let error = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict), "{error}");
    assert!(app.state.pending_record.is_some());
    assert_eq!(app.state.publication.accepted(), accepted.as_ref());
    assert_eq!(w.published(id), published);
}

/// A read that delivers a kept record with the Homeserver down reports the
/// failed publication once.
#[tokio::test]
async fn test_own_record_read_reports_a_failed_publication_once() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    app.take_events();
    w.homeserver.set_down(true);
    let report = app.receive(None).await.unwrap();
    let failed = report
        .events
        .iter()
        .filter(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
        .count();
    assert_eq!(failed, 1, "{:?}", report.events);
}

/// The call's mode decides: a two-step leave after an immediate one that failed
/// at the Dispatch waits for the delete.
#[tokio::test]
async fn test_own_record_two_step_leave_after_a_failed_immediate_one_waits() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.homeserver.set_down(true);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/leave".into(),
        after: 0,
    });
    app.leave(LeaveMode::Immediate(UserConfirmed::new()))
        .await
        .unwrap_err();
    assert!(!w.dispatch.app(&id).departed);
    let error = app.leave(LeaveMode::TwoStep).await.unwrap_err();
    assert!(matches!(error, AppError::Transport(_)), "{error:?}");
    assert!(!w.dispatch.app(&id).departed);
    w.homeserver.set_down(false);
    app.leave(LeaveMode::TwoStep).await.unwrap();
    assert!(w.dispatch.app(&id).departed);
    assert!(w.published(id).is_none());
}

/// An app whose devices share its keys writes a missing copy back right after
/// the Dispatch accepts its `app.put` at a read's start, also when the read's feed then fails.
#[tokio::test]
async fn test_own_record_delivery_at_a_read_start_writes_a_missing_copy_back() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.set_multi_device(true).await.unwrap();
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    let kept = app.record().clone();
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    app.receive(None).await.unwrap_err();
    assert_eq!(w.held(id).as_ref(), Some(&kept));
    assert_eq!(w.published(id), Some(bytes_of(&kept)));
}

/// A later record that superseded a kept one carries another certificate: a renewal
/// another device took, whose `cert.put` the feed shows only as a stub. The newest own
/// `identity.json` lists it, so the app takes it with that record as after a restore
/// (Dispatch spec 3.2 step 3): nothing is signed over it, and an unchanged record call signs
/// nothing.
#[tokio::test]
async fn test_own_record_superseded_by_a_record_under_a_renewal_takes_the_renewal() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    // Another device takes a renewal and puts a later record carrying it.
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&w, &app);
    let accepts = w.protocol.accepts(&renewed);
    let mut later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    let puts = w.app_puts();
    app.receive(None).await.unwrap();
    assert!(app.state.pending_record.is_none());
    assert_eq!(app.state.publication.accepted(), Some(later.signed()));
    assert_eq!(app.cert().hash(), renewed.hash());
    assert_eq!(app.record(), later.signed());
    app.update_accepts().await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(w.app_puts(), puts, "signed over the later record");
    assert_eq!(w.held(id).as_ref(), Some(later.signed()));
}

/// The signer's renewal reaches the app's feed as a `cert.put` before the `identity.json`
/// that lists it: the app holds the renewal and keeps presenting the old certificate.
fn store_renewal_unlisted(w: &World, app: &App) -> pubky_dispatch_core::records::AppCert {
    use pubky_dispatch_core::ops::KeyBundlePut;
    use pubky_dispatch_core::records::seal_bundle_parts;
    let me = app.app_id();
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let has_keys = |s: &str| SampleProtocol::default().has_keys(s);
    let epoch = w.dispatch.identity_doc().unwrap().data_epoch();
    let mut batch = vec![OpKind::CertPut {
        target_app_id: me,
        cert: renewed.signed().clone(),
    }];
    for part in seal_bundle_parts(&w.alice, &renewed, 1, epoch, &has_keys).unwrap() {
        batch.push(OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id: me,
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }));
    }
    w.dispatch.signer_batch(batch).unwrap();
    renewed
}

/// Put the wallet certificate at the Dispatch without listing it or delivering bundles.
fn renew_without_listing(w: &World, id: [u8; 16], scopes: &[&str]) -> AppCert {
    w.clock.advance_ms(1_000);
    let renewed = cert_for(&w.alice, &app_keys("wallet"), w.clock.now_ms(), scopes);
    w.dispatch
        .signer_batch(vec![OpKind::CertPut {
            target_app_id: id,
            cert: renewed.signed().clone(),
        }])
        .unwrap();
    renewed
}

/// The signer lists `renewed`, the renewal of `old`.
pub(super) fn list_renewal(
    w: &World,
    me: [u8; 16],
    old: &pubky_dispatch_core::records::AppCert,
    renewed: &pubky_dispatch_core::records::AppCert,
) {
    use pubky_dispatch_core::records::{ListedApp, RenewedCert};
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != me);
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
}

/// Taking a newer listing must save it before presenting the kept certificate. If the
/// write's answer is lost, the next read still owes adoption at that same version.
#[tokio::test]
async fn test_own_record_renewal_identity_save_precedes_adoption_and_retries_once() {
    use crate::error::StoreError;

    for applied in [false, true] {
        for reopen in [false, true] {
            let w = World::new();
            let mut app = w.join("wallet").await;
            let id = app.app_id();
            let old = app.cert().clone();
            let record = app.record().clone();
            w.clock.advance_ms(1_000);
            let renewed = store_renewal_unlisted(&w, &app);
            app.receive(None).await.unwrap();
            assert_eq!(app.kept_renewal(), Some(&renewed));
            let prior = app.state.own_doc.version();
            let puts = w.app_puts();
            list_renewal(&w, id, &old, &renewed);
            let listed = w.dispatch.identity_doc().unwrap();
            let version = listed.version();
            let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
            app.set_store(crate::store::StoreHandle::inline(store.clone()));
            let key = crate::app::state::key::ident_doc(&app.identity());
            let error = if applied {
                store.apply_put_once_as_unknown(key.as_bytes());
                StoreError::Unknown
            } else {
                store.fail_put_once(key.as_bytes());
                StoreError::Unavailable
            };
            assert_eq!(app.take_own_copy(listed).await, Err(AppError::Store(error)));
            assert!(
                !app.take_events()
                    .iter()
                    .any(|event| matches!(event, AppEvent::CertificateTaken { .. }))
            );
            assert_eq!(w.app_puts(), puts);

            if reopen {
                drop(app);
                app = w.load(id).await;
            } else {
                app.ready_local().await.unwrap();
            }
            assert_eq!(
                app.state.own_doc.version(),
                if applied { version } else { prior }
            );
            assert_eq!(app.cert(), &old);
            assert_eq!(app.record(), &record);
            assert_eq!(app.kept_renewal(), Some(&renewed));
            assert!(app.state.pending_record.is_none());

            app.receive(None).await.unwrap();
            assert_eq!(app.cert(), &renewed);
            assert_eq!(w.held(id).as_ref(), Some(app.record()));
            app.receive(None).await.unwrap();
            assert_eq!(w.app_puts(), puts + 1);
        }
    }
}

/// The app saw the renewal's `cert.put` but not yet the `identity.json` listing it,
/// and its kept record was applied and then superseded by another device's later record
/// under the renewal. The app takes the later record with the renewal, and signs
/// nothing over it.
#[tokio::test]
async fn test_own_record_superseded_under_a_renewal_the_app_holds_keeps_the_later_body() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = store_renewal_unlisted(&w, &app);
    app.receive(None).await.unwrap();
    assert!(app.state.renewal.is_some(), "the cert.put was not seen");
    assert_eq!(app.cert().hash(), old.hash());
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    list_renewal(&w, id, &old, &renewed);
    w.clock.advance_ms(1_000);
    let accepts = w.protocol.accepts(&renewed);
    let mut later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    let puts = w.app_puts();
    let outcome = app.receive(None).await;
    let held = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert_eq!(app.cert().hash(), renewed.hash(), "{outcome:?}");
    assert_eq!(app.record(), later.signed());
    assert_eq!(app.state.publication.accepted(), Some(later.signed()));
    assert!(app.state.pending_record.is_none());
    assert_eq!(
        w.app_puts(),
        puts,
        "signed over the later record: the Dispatch holds protocols {:?} ({outcome:?})",
        held.body().protocols.keys().collect::<Vec<_>>()
    );
}

/// A Dispatch whose directory shows a later record of the app under a certificate the
/// newest `identity.json` doesn't list (a faulty one). The app takes nothing of that record:
/// it is not accepted, and never published over the good Homeserver copy.
#[tokio::test]
async fn test_own_record_superseded_by_an_unlisted_record_publishes_nothing_of_it() {
    use pubky_dispatch_core::enc::zbase32_encode;
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let published = w.published(id);
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    w.clock.advance_ms(1_000);
    let unlisted = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    let accepts = w.protocol.accepts(&unlisted);
    let shown = AppRecordBody::new(&unlisted, accepts, w.clock.now_ms());
    let shown = AppRecord::sign(&app_keys("wallet"), shown).unwrap();
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([{ "app_id": zbase32_encode(&id), "record": shown.signed(), "receive_key": null }]),
    });
    let outcome = app.receive(None).await;
    assert_ne!(
        w.published(id),
        Some(bytes_of(shown.signed())),
        "the app published a record under an unlisted certificate: {outcome:?}"
    );
    assert_ne!(
        app.state.publication.accepted(),
        Some(shown.signed()),
        "taken as accepted ({outcome:?}); Homeserver held {:?} before",
        published.is_some()
    );
}

/// A `409` naming no record, with a directory (a faulty one) showing a different
/// record of the app at the kept record's own `updated_at`: no later record superseded it,
/// so it is a refusal, and nothing of the shown record is taken.
#[tokio::test]
async fn test_own_record_conflict_naming_no_record_with_a_same_time_record_keeps_it() {
    use pubky_dispatch_core::enc::zbase32_encode;
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let accepted = app.state.publication.accepted().cloned();
    w.clock.advance_ms(1_000);
    let accepts = record_of(&app).body().accepts.clone();
    let mut shown = AppRecordBody::new(app.cert(), accepts, w.clock.now_ms());
    shown.protocols.insert("calendar".into(), Map::new());
    let shown = AppRecord::sign(&app_keys("wallet"), shown).unwrap();
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([{ "app_id": zbase32_encode(&id), "record": shown.signed(), "receive_key": null }]),
    });
    let outcome = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await;
    assert_eq!(record_of(&app).updated_at(), shown.updated_at());
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(app.state.pending_record.is_some());
    assert_eq!(app.state.publication.accepted(), accepted.as_ref());
    let updated_at = shown.updated_at();
    assert!(
        app.take_events().iter().any(|e| matches!(
            e,
            AppEvent::OwnRecordConflict { updated_at: at } if *at == updated_at
        )),
        "expected OwnRecordConflict event for equal-time different body"
    );
}

/// A `409` naming no record, with a directory showing a record whose `updated_at` is more
/// than `CLOCK_TOLERANCE_MS` ahead of the device clock: the far-future record is ignored
/// and takes part in no comparison; at the exact tolerance boundary it supersedes the kept
/// record (Dispatch spec 4.2).
#[tokio::test]
async fn test_own_record_directory_comparison_ignores_record_ahead_of_clock_tolerance() {
    use pubky_dispatch_core::enc::zbase32_encode;
    use pubky_dispatch_core::records::CLOCK_TOLERANCE_MS;
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let accepted = app.state.publication.accepted().cloned();
    w.clock.advance_ms(1_000);
    let accepts = record_of(&app).body().accepts.clone();
    let ahead_time = w.clock.now_ms() + CLOCK_TOLERANCE_MS + 1;
    let mut far_future = AppRecordBody::new(app.cert(), accepts, ahead_time);
    far_future.protocols.insert("calendar".into(), Map::new());
    let far_future = AppRecord::sign(&app_keys("wallet"), far_future).unwrap();

    // More than CLOCK_TOLERANCE_MS ahead: ignored, pending record stays, not adopted.
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([{ "app_id": zbase32_encode(&id), "record": far_future.signed(), "receive_key": null }]),
    });
    let outcome = app
        .set_protocol_member(PROTO, member(json!({ "a": 1 })), None)
        .await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(app.state.pending_record.is_some());
    assert_eq!(app.state.publication.accepted(), accepted.as_ref());
    assert_ne!(app.record(), far_future.signed());

    // Advance 1 ms so `ahead_time == now + CLOCK_TOLERANCE_MS`: now within tolerance and
    // adopted as the superseding record.
    w.clock.advance_ms(1);
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "apps".into(),
        value: json!([{ "app_id": zbase32_encode(&id), "record": far_future.signed(), "receive_key": null }]),
    });
    let _ = app.publish_record().await.unwrap();
    assert!(app.state.pending_record.is_none());
    assert_eq!(app.record(), far_future.signed());
    assert_eq!(app.state.publication.accepted(), Some(far_future.signed()));
}

/// After a restore with no accepted record (`accepted` is `None`), building over the
/// service's verified record lets the service's verified members win and holds differing
/// local members aside for their owners (Dispatch spec 4.2, 12.4).
#[tokio::test]
async fn test_own_record_over_without_accepted_prefers_service_members_and_holds_local_aside() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let base_accepts = record_of(&app).body().accepts.clone();

    // Put a local change that fails before reaching the service, leaving `pending_record`
    // set while the service holds another verified record under the same certificate.
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    assert!(app.state.pending_record.is_some());
    // Simulate a restored state with no record accepted from this installation.
    app.state.publication = Default::default();

    // Another device wrote `{"a": 2}` at the same or later timestamp at the Dispatch.
    let mut service_body = AppRecordBody::new(app.cert(), base_accepts, w.clock.now_ms());
    service_body
        .protocols
        .insert(PROTO.into(), member(json!({ "a": 2 })).unwrap());
    let service_record = AppRecord::sign(&app_keys("wallet"), service_body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(service_record.signed().clone());
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "record": service_record.signed() }),
    });

    app.take_events();
    // Resolving the conflict holds the displaced local member aside, so publication waits
    // until the owner decides on the held edit (Dispatch spec 4.2, 12.4).
    assert_eq!(
        app.publish_record().await.unwrap(),
        Publication::AwaitingRecord
    );
    // The service's verified member won in the newly signed record.
    assert_eq!(
        record_of(&app).body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
    // The displaced local member was held aside for its owner.
    let held = app.held_record_edit(PROTO).await.unwrap().unwrap();
    assert_eq!(held.member, member(json!({ "a": 1 })));
    assert!(
        app.take_events().iter().any(|e| matches!(
            e,
            AppEvent::RecordEditsHeld { protocols, .. } if protocols == &[PROTO.to_string()]
        )),
        "expected RecordEditsHeld for displaced local member"
    );
    // Once the owner clears the held edit, publication completes normally.
    app.clear_held_record_edit(PROTO).await.unwrap();
    assert_eq!(app.publish_record().await.unwrap(), Publication::Published);
}

#[tokio::test]
async fn test_own_record_over_without_accepted_does_not_hold_missing_local_member_aside() {
    // With `accepted == None`, a member present on the service's verified record (for example
    // added by another device) that is absent from this device's local record must be adopted
    // without inventing a held `None` removal or blocking publication (Dispatch spec 4.2, 12.4).
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let base_accepts = record_of(&app).body().accepts.clone();

    // Leave a pending local record that carries no member for `PROTO` and clear `accepted`.
    w.clock.advance_ms(1_000);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.set_protocol_member(PROTO, None, Some(w.clock.now_ms() + 60_000))
        .await
        .unwrap_err();
    assert!(app.state.pending_record.is_some());
    assert!(record_of(&app).body().protocol(PROTO).is_none());
    app.state.publication = Default::default();

    // Another device added `PROTO: {"a": 2}` at the Dispatch.
    let mut service_body = AppRecordBody::new(app.cert(), base_accepts, w.clock.now_ms());
    service_body
        .protocols
        .insert(PROTO.into(), member(json!({ "a": 2 })).unwrap());
    let service_record = AppRecord::sign(&app_keys("wallet"), service_body).unwrap();
    w.dispatch.lock().apps.get_mut(&id).unwrap().record = Some(service_record.signed().clone());
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "record": service_record.signed() }),
    });

    app.take_events();
    assert_eq!(app.publish_record().await.unwrap(), Publication::Published);
    assert_eq!(
        record_of(&app).body().protocol(PROTO),
        member(json!({ "a": 2 })).as_ref()
    );
    assert_eq!(app.held_record_edit(PROTO).await.unwrap(), None);
    assert!(
        !app.take_events()
            .iter()
            .any(|e| matches!(e, AppEvent::RecordEditsHeld { .. })),
        "missing local member must not raise RecordEditsHeld"
    );
}

/// The drop of a superseded kept record and the take of the later one are in the store: a
/// load after them presents the later record as accepted, and an unchanged record call
/// signs nothing.
#[tokio::test]
async fn test_own_record_superseding_record_taken_holds_across_a_load() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    w.clock.advance_ms(1_000);
    let accepts = record_of(&app).body().accepts.clone();
    let mut later = AppRecordBody::new(app.cert(), accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    app.receive(None).await.unwrap();
    drop(app);
    let mut loaded = w.load_publishing_on(w.store.clone(), id).await;
    assert_eq!(loaded.state.publication.accepted(), Some(later.signed()));
    assert_eq!(loaded.record(), later.signed());
    let puts = w.app_puts();
    loaded.update_accepts().await.unwrap();
    assert_eq!(w.app_puts(), puts, "an unchanged call signed again");
}

/// Taking a superseding record resets the Homeserver check: the read that takes it
/// compares the copy with it at once, though the copy was checked minutes before, and
/// writes the newer record over the older copy (Dispatch spec 4.2).
#[tokio::test]
async fn test_own_record_superseding_record_taken_is_checked_on_the_homeserver_at_once() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    let before = w.published(id);
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    // Another device puts a later record, and its Homeserver write is lost.
    w.clock.advance_ms(1_000);
    let accepts = record_of(&app).body().accepts.clone();
    let later = AppRecordBody::new(app.cert(), accepts, w.clock.now_ms());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    // The re-send is answered as one whose batch the Dispatch holds without its proofs.
    w.dispatch.fail_next(Fault::Error {
        path: "/ops".into(),
        code: ErrorCode::Conflict,
        current: json!({}),
    });
    assert_eq!(w.published(id), before);
    app.receive(None).await.unwrap();
    assert_eq!(app.state.publication.accepted(), Some(later.signed()));
    assert_eq!(w.published(id), Some(bytes_of(later.signed())));
}

/// The later record another device put carries a renewal, and the directory read that
/// would take it fails. The app still comes to present the renewal, and its next record
/// call doesn't leave every read failing.
#[tokio::test]
async fn test_own_record_superseded_under_a_renewal_whose_take_fails_recovers() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    w.clock.advance_ms(1_000);
    edit_with_lost_answer(&w, &mut app).await.unwrap_err();
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&w, &app);
    let accepts = w.protocol.accepts(&renewed);
    let mut later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    // The first directory read goes through, the second fails.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 1,
    });
    let first = app.receive(None).await;
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        let _ = app.receive(None).await;
    }
    let taken = app.cert().hash() == renewed.hash();
    w.clock.advance_ms(1_000);
    let call = app.update_accepts().await;
    let mut reads = Vec::new();
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        reads.push(app.receive(None).await.map(|_| ()));
    }
    assert!(
        taken && reads.iter().all(Result::is_ok),
        "renewal taken: {taken}; first read {first:?}; update_accepts {call:?}; reads {reads:?}"
    );
    let held = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert!(held.body().protocol("calendar").is_some());
}

/// Another device takes a renewal and puts a record carrying it while this device is
/// offline, with no record kept here. This device comes to present the renewal, and its
/// next record call doesn't leave every read failing.
#[tokio::test]
async fn test_own_record_renewal_another_device_took_while_offline_is_taken() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    app.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&w, &app);
    let accepts = w.protocol.accepts(&renewed);
    let mut later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    w.clock.advance_ms(1_000);
    let mut reads = Vec::new();
    for _ in 0..2 {
        w.clock.advance_ms(1_000);
        reads.push(app.receive(None).await.map(|_| ()));
    }
    let taken = app.cert().hash() == renewed.hash();
    w.clock.advance_ms(1_000);
    let call = app
        .set_protocol_member(PROTO, member(json!({ "b": 2 })), None)
        .await;
    w.clock.advance_ms(1_000);
    let after = app.receive(None).await.map(|_| ());
    assert!(
        taken && after.is_ok(),
        "renewal taken: {taken}; reads {reads:?}; a change {call:?}; read after {after:?}"
    );
}

/// A listed renewal no record in the directory carries yet: a read looks once and takes
/// nothing, looks again only once the doc cache's interval has passed, and takes it then
/// from the record another device has put meanwhile.
#[tokio::test]
async fn test_own_record_listed_renewal_not_in_the_directory_is_looked_for_again_later() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    list_renewal(&w, id, &old, &renewed);
    app.refresh_identity().await.unwrap();
    let _ = app.receive(None).await;
    let looked = app.renewal_looked_ms.expect("looked, and found nothing");
    assert_eq!(app.cert().hash(), old.hash());
    w.clock.advance_ms(1_000);
    let _ = app.receive(None).await;
    assert_eq!(app.renewal_looked_ms, Some(looked), "not looked again yet");
    // Another device puts its record under the renewal; the next look takes it.
    let accepts = w.protocol.accepts(&renewed);
    let later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    // The directory now has a usable renewal. A look before the deadline
    // must neither take it nor postpone the next one.
    w.clock.set_ms(looked + crate::app::DOC_CACHE_MS - 1);
    assert!(app.take_renewal_listed_elsewhere().await.unwrap().is_none());
    assert_eq!(app.cert().hash(), old.hash());
    assert_eq!(app.renewal_looked_ms, Some(looked));
    w.clock.advance_ms(1);
    let _ = app.receive(None).await;
    assert_eq!(app.cert().hash(), renewed.hash());
    assert_eq!(app.renewal_looked_ms, None);
    app.receive(None).await.unwrap();
}

/// Another device takes a renewal and puts its record while this device, offline, keeps a
/// record change under the old certificate. The read that takes the renewal keeps the
/// change, signed anew under it: the app stays current and the Dispatch comes to hold it.
#[tokio::test]
async fn test_take_listed_renewal_kept_record_under_the_old_cert() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    assert!(app.state.pending_record.is_some());
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&w, &app);
    let accepts = w.protocol.accepts(&renewed);
    let mut later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    let mut reads = Vec::new();
    for _ in 0..3 {
        w.clock.advance_ms(1_000);
        reads.push(app.receive(None).await.map(|r| r.stopped));
    }
    assert!(
        !app.state.provider.is_gone(),
        "marked gone; reads {reads:?}"
    );
    assert_eq!(app.cert().hash(), renewed.hash());
    let held = AppRecord::verify(&w.held(id).unwrap(), &app.identity()).unwrap();
    assert_eq!(held.cert().hash(), renewed.hash());
    assert_eq!(
        held.body().protocols.get(PROTO),
        member(json!({ "a": 1 })).as_ref()
    );
}

/// After a renewal is taken from the directory, the publish check compares the Homeserver
/// copy with the record taken, as after a superseding record's take: the older copy is
/// replaced, and a missing copy is written back as the record taken, never the older one.
#[tokio::test]
async fn test_take_listed_renewal_publish_check_compares_the_taken_record() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&w, &app);
    let accepts = w.protocol.accepts(&renewed);
    let mut later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    later.protocols.insert("calendar".into(), Map::new());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    app.refresh_identity().await.unwrap();
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
    assert_eq!(app.state.publication.accepted(), Some(later.signed()));
    w.clock.advance_ms(PUBLISHED_CHECK_MS + 1);
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(later.signed())));
    app.set_multi_device(true).await.unwrap();
    w.homeserver.remove(w.alice.public(), &app_record_path(&id));
    w.clock.advance_ms(PUBLISHED_CHECK_MS + 1);
    app.receive(None).await.unwrap();
    assert_eq!(w.published(id), Some(bytes_of(later.signed())));
}

/// The app holds a later renewal's `cert.put` while its own `identity.json` still lists the
/// renewal another device took. Taking that one keeps the later one, which the next
/// `identity.json` lists, and the app takes it then.
#[tokio::test]
async fn test_take_listed_renewal_keeps_a_later_held_renewal() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    w.clock.advance_ms(1_000);
    let renewed = super::flows::renew_listed(&w, &app);
    let accepts = w.protocol.accepts(&renewed);
    let later = AppRecordBody::new(&renewed, accepts, w.clock.now_ms());
    let later = AppRecord::sign(&app_keys("wallet"), later).unwrap();
    delivers(&w, &later);
    let third = renew_without_listing(&w, me, &["sample-a"]);
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    assert_eq!(app.kept_renewal().map(|r| r.hash()), Some(third.hash()));
    w.clock.advance_ms(1_000);
    app.receive(None).await.unwrap();
    list_renewal(&w, me, &renewed, &third);
    for _ in 0..3 {
        w.clock.advance_ms(crate::app::DOC_CACHE_MS);
        app.receive(None).await.unwrap();
    }
    assert_eq!(
        app.cert().hash(),
        third.hash(),
        "the later renewal was dropped"
    );
}

/// A listed certificate that isn't a renewal of the one held, here one issued before it,
/// is never taken from the directory: the look finds nothing it may take, is paced, and the
/// reads go on.
#[tokio::test]
async fn test_own_record_listed_certificate_that_doesnt_renew_is_not_taken() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    let earlier = cert_for(
        &w.alice,
        &app_keys("wallet"),
        old.issued_at() - 1_000,
        &["sample-a"],
    );
    list_renewal(&w, id, &old, &earlier);
    w.clock.advance_ms(1_000);
    let accepts = w.protocol.accepts(&earlier);
    let record = AppRecordBody::new(&earlier, accepts, w.clock.now_ms());
    let record = AppRecord::sign(&app_keys("wallet"), record).unwrap();
    delivers(&w, &record);
    app.refresh_identity().await.unwrap();
    let _ = app.receive(None).await;
    assert_eq!(
        app.cert().hash(),
        old.hash(),
        "not a renewal of the one held"
    );
    assert!(app.renewal_looked_ms.is_some(), "looked, and paced");
}

/// A look whose directory carries a newer own `identity.json` that removes the app takes
/// it, and the read stops there, telling the host.
#[tokio::test]
async fn test_own_record_look_that_brings_the_apps_removal_stops_the_read() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    list_renewal(&w, id, &old, &renewed);
    app.refresh_identity().await.unwrap();
    w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != id);
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: id,
            distrust_from: w.clock.now_ms(),
        });
    });
    let report = app.receive(None).await.unwrap();
    assert!(report.stopped, "{:?}", report.events);
    assert!(
        report.events.iter().any(|e| matches!(e, AppEvent::Removed)),
        "{:?}",
        report.events
    );
}

/// A look whose directory read fails doesn't fail the read: only a record write is
/// refused under the earlier certificate, so the read goes on, and the look is paced.
#[tokio::test]
async fn test_own_record_look_that_fails_lets_the_read_go_on() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let id = app.app_id();
    app.receive_known(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    list_renewal(&w, id, &old, &renewed);
    app.refresh_identity().await.unwrap();
    let (note, _) = w.note(id, "hello");
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let report = app.receive_known(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::MessageReceived { seq, .. } if *seq == note)),
        "{:?}",
        report.events
    );
    assert!(app.renewal_looked_ms.is_some());
}

/// A look whose directory carries a newer own `identity.json` that raises the data epoch and
/// removes the app, or names another service. The read stops at that document, before its feed,
/// and hands nothing over. A removed app asks for no key of the new epoch, which the service would
/// refuse it. One that follows the identity asks, and goes on to the other service all the same when
/// this one doesn't answer: a request to that service follows the unanswered one.
#[tokio::test]
async fn test_take_listed_renewal_stops_the_read_at_a_document_with_an_epoch_rise() {
    for moves in [false, true] {
        stops_at_a_document_with_an_epoch_rise(moves).await;
    }
}

async fn stops_at_a_document_with_an_epoch_rise(moves: bool) {
    let w = World::new();
    // Requests go by origin, and are logged. Nothing is routed to the next service.
    let router = super::providers::Router::of(&w);
    let request = w.approve(&app_keys("wallet"), &["sample-a"]);
    let env = router.env(&w, w.store.clone());
    let mut app = App::join(env, w.protocol.clone(), publishing(), request)
        .await
        .unwrap();
    w.clock.advance_ms(1);
    let id = app.app_id();
    app.receive(None).await.unwrap();
    let old = app.cert().clone();
    w.clock.advance_ms(1_000);
    let renewed = cert_for(
        &w.alice,
        &app_keys("wallet"),
        w.clock.now_ms(),
        &["sample-a"],
    );
    list_renewal(&w, id, &old, &renewed);
    app.refresh_identity().await.unwrap();
    // A batch kept from an earlier call, which a read sends again before its feed.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.submit_batch(
        crate::app::OpBatch::new().op(pubky_dispatch_core::ops::OpKind::AllowPut {
            pubky: [10; 32],
            reason: pubky_dispatch_core::admission::PeerReason::Reply,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    let (note, _) = w.note(id, "hello");
    if moves {
        let next = super::providers::next_key().verifying_key().to_bytes();
        let doc = w.signer.sign_next(|body| {
            body.generation += 1;
            body.inbox = Inbox::new(super::providers::NEXT, next);
            body.data_epoch += 1;
        });
        w.dispatch.fail_next(Fault::Replace {
            path: "/directory".into(),
            member: "identity".into(),
            value: serde_json::to_value(doc.unwrap().signed()).unwrap(),
        });
    } else {
        w.next_doc(|body| {
            body.apps.retain(|a| a.app_id != id);
            body.removed.push(pubky_dispatch_core::records::RemovedApp {
                app_id: id,
                distrust_from: w.clock.now_ms(),
            });
            body.data_epoch += 1;
        });
        w.dispatch.lock().directory_to_removed = true;
    }
    // A key fetch after the look took the document would meet the first fault, and the kept
    // batch, sent again after it, the second.
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/keys".into(),
        after: 0,
    });
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    let reads = w.dispatch.lock().feed_reads;
    let sent = router.log().len();
    let read = app.receive(None).await;
    let left: Vec<String> = w
        .dispatch
        .lock()
        .faults
        .iter()
        .map(|fault| match fault {
            Fault::Unreachable { path, .. } => path.clone(),
            _ => String::new(),
        })
        .collect();
    let unsent: &[&str] = if moves { &["/ops"] } else { &["/keys", "/ops"] };
    assert_eq!(left, unsent, "moves {moves}");
    // It stops at the document the look took, before its feed.
    assert_eq!(
        w.dispatch.lock().feed_reads,
        reads,
        "no feed read after the document"
    );
    if moves {
        // It went on to the next service, where nothing answers.
        let log = router.log().split_off(sent);
        let old = crate::testing::DISPATCH_ORIGIN;
        let keys = log
            .iter()
            .position(|line| line.contains(old) && line.ends_with("/keys"))
            .expect("the old service is asked for keys");
        assert!(
            log[keys + 1..]
                .iter()
                .any(|line| line.contains(super::providers::NEXT)),
            "no request to the next service after the keys: {log:?}"
        );
        assert!(read.unwrap_err().refused_or_failed());
        return;
    }
    let report = read.unwrap();
    assert!(report.stopped, "{:?}", report.events);
    // Told once: the read stops at the removal rather than going on to find it again.
    let removed = |e: &&AppEvent| matches!(e, AppEvent::Removed);
    let told = report.events.iter().filter(removed).count();
    assert_eq!(told, 1, "{:?}", report.events);
    let note = |e: &AppEvent| matches!(e, AppEvent::MessageReceived { seq, .. } if *seq == note);
    assert!(!report.events.iter().any(note), "{:?}", report.events);
}

#[tokio::test]
async fn test_own_record_lifetime_uses_the_signed_time_after_clock_rollback() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let lifetime = pubky_dispatch_core::records::DAY_MS;
    app.set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 1 })), Some(lifetime))
        .await
        .unwrap();
    let first = record_of(&app);
    assert_eq!(first.expires_at(), Some(first.updated_at() + lifetime));
    let id = app.app_id();
    drop(app);
    let clock = Arc::new(TestClock::new(w.clock.now_ms() - 60_000));
    let env = AppEnv { clock, ..w.env() };
    let mut app = App::load(env, w.protocol.clone(), publishing(), id)
        .await
        .unwrap();
    for renew in [false, true] {
        w.clock.advance_ms(1);
        let before = record_of(&app);
        if renew {
            app.renew_record_with_lifetime(PROTO, Some(lifetime))
                .await
                .unwrap();
        } else {
            app.set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 2 })), Some(lifetime))
                .await
                .unwrap();
        }
        let after = record_of(&app);
        assert_eq!(after.updated_at(), before.updated_at() + 1);
        assert_eq!(after.expires_at(), Some(after.updated_at() + lifetime));
        assert_eq!(
            after.body().protocol(PROTO),
            member(json!({ "a": 2 })).as_ref()
        );
        let published: SignedDoc = serde_json::from_slice(&w.published(id).unwrap()).unwrap();
        let read = AppRecord::verify(&published, &app.identity()).unwrap();
        assert_eq!(read.signed(), app.record());
        assert_eq!(w.held(id).as_ref(), Some(read.signed()));
        assert!(!read.is_ahead(w.clock.now_ms()));
        assert!(read.trusted_until(86_400) > w.clock.now_ms());
    }
    w.clock.advance_ms(1);
    app.set_protocol_member_with_lifetime(PROTO, None, None)
        .await
        .unwrap();
    assert!(record_of(&app).body().protocol(PROTO).is_none());
    assert_eq!(record_of(&app).expires_at(), None);
}

#[tokio::test]
async fn test_own_record_lifetime_refuses_unwritable_times_before_keeping() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let ns = crate::store::client_namespace(&app.app_id());
    let before = w.store.scan(&ns, b"", None, u32::MAX).unwrap();
    let record = app.record().clone();
    let puts = w.app_puts();
    let writes = w.record_writes(app.app_id());
    for lifetime in [0, u64::MAX, pubky_dispatch_core::time::MAX_TIME_MS] {
        for renew in [false, true] {
            let result = if renew {
                app.renew_record_with_lifetime(PROTO, Some(lifetime)).await
            } else {
                app.set_protocol_member_with_lifetime(
                    PROTO,
                    member(json!({ "a": 2 })),
                    Some(lifetime),
                )
                .await
            };
            assert!(
                matches!(result, Err(AppError::Refused(Refusal::Usage(_)))),
                "{result:?}"
            );
            assert_eq!(app.record(), &record);
            assert_eq!(w.store.scan(&ns, b"", None, u32::MAX).unwrap(), before);
            assert_eq!(w.app_puts(), puts);
            assert_eq!(w.record_writes(app.app_id()), writes);
        }
    }
}

#[tokio::test]
async fn test_own_record_lifetime_keeps_exact_unknown_delivery_across_reload() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    app.set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 1 })), Some(86_400_000))
        .await
        .unwrap_err();
    let signed = app.record().clone();
    let record = record_of(&app);
    assert_eq!(record.expires_at(), Some(record.updated_at() + 86_400_000));
    let id = app.app_id();
    drop(app);
    w.clock.advance_ms(1_000);
    let mut app = w.load_publishing_on(w.store.clone(), id).await;
    app.publish_record().await.unwrap();
    assert_eq!(app.record(), &signed);
    assert_eq!(w.held(id).as_ref(), Some(&signed));
    assert_eq!(w.published(id), Some(bytes_of(&signed)));
}

#[tokio::test]
async fn test_own_record_lifetime_conflict_in_a_run_resolves_at_new_timestamp() {
    // In one run: after a load, a kept record another device went past is held aside
    // instead (`own_record::load_base`).
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let day = pubky_dispatch_core::records::DAY_MS;
    app.set_protocol_member_with_lifetime(PROTO, member(json!({"a": 1})), Some(day))
        .await
        .unwrap();
    let first = record_of(&app);
    w.clock.advance_ms(1);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.set_protocol_member_with_lifetime(PROTO, member(json!({"a": 2})), Some(day))
        .await
        .unwrap_err();
    let pending = app.record().clone();
    let mut other = first.body().clone();
    w.clock.advance_ms(2 * day);
    other.updated_at = w.clock.now_ms();
    other.expires_at = Some(other.updated_at + day);
    let other = AppRecord::sign(&app_keys("wallet"), other).unwrap();
    delivers(&w, &other);
    let id = app.app_id();
    w.clock.advance_ms(1);
    app.publish_record().await.unwrap();
    let record = record_of(&app);
    assert_ne!(app.record(), &pending);
    assert!(record.updated_at() > other.updated_at());
    assert_eq!(record.expires_at(), Some(record.updated_at() + day));
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({"a": 2})).as_ref()
    );
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_lifetime_rollback_samples_current_time_before_signing() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let day = pubky_dispatch_core::records::DAY_MS;
    app.set_protocol_member_with_lifetime(PROTO, member(json!({"a": 1})), Some(day))
        .await
        .unwrap();
    let before = app.record().clone();
    let policies = app.record_expiries().await.unwrap();
    let puts = w.app_puts();
    let id = app.app_id();
    let clock = Arc::new(TestClock::new(w.clock.now_ms() - 40 * day));
    drop(app);
    w.clock.advance_ms(31 * day);
    let mut app = App::load(
        AppEnv { clock, ..w.env() },
        w.protocol.clone(),
        publishing(),
        id,
    )
    .await
    .unwrap();
    // The read of the base after the load, before the renewal (Dispatch spec 4.2).
    app.read_base_after_load().await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 0,
    });
    app.renew_record_with_lifetime(PROTO, Some(day))
        .await
        .unwrap_err();
    assert_eq!(app.record(), &before);
    assert_eq!(app.record_expiries().await.unwrap(), policies);
    assert!(app.state.pending_record.is_none());
    assert_eq!(w.app_puts(), puts);
    app.renew_record_with_lifetime(PROTO, Some(day))
        .await
        .unwrap();
    let record = record_of(&app);
    assert!(record.updated_at() >= w.clock.now_ms());
    assert_eq!(record.expires_at(), Some(record.updated_at() + day));
    assert!(record.trusted_until(86_400) > w.clock.now_ms());
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

/// The default protocol hook carries the signed member and the local expiry ask
/// independently when the app takes a renewed certificate (Dispatch spec 3.2 step 3).
#[tokio::test]
async fn test_renewal_member_default_carries_members_and_asks() {
    for (has_member, has_ask) in [(false, false), (false, true), (true, false), (true, true)] {
        let w = World::new();
        let mut app = w.join_publishing("wallet").await;
        let expected = if has_member {
            member(json!({ "room": 1 }))
        } else {
            None
        };
        let deadline = has_ask.then(|| w.clock.now_ms() + pubky_dispatch_core::records::DAY_MS);
        if has_member {
            // The other device's member arrives with no expiry ask in this store.
            app.set_multi_device(true).await.unwrap();
            let backup = app.backup().await.unwrap();
            let mut other = restored_publishing(&w, &backup).await;
            other.receive(None).await.unwrap();
            app.take_device_keys(other.device_keys()).await.unwrap();
            other
                .set_protocol_member(PROTO, expected.clone(), None)
                .await
                .unwrap();
            app.receive(None).await.unwrap();
        }
        if let Some(at) = deadline {
            w.clock.advance_ms(1);
            app.renew_record(PROTO, Some(at)).await.unwrap();
        }
        let ask = deadline.map(crate::app::RecordExpiry::At);
        assert_eq!(record_of(&app).body().protocol(PROTO), expected.as_ref());
        assert_eq!(
            app.record_expiries().await.unwrap().get(PROTO),
            ask.as_ref()
        );

        w.clock.advance_ms(1_000);
        let renewed = super::flows::renew_listed(&w, &app);
        app.receive(None).await.unwrap();
        let record = record_of(&app);
        assert_eq!(record.cert().hash(), renewed.hash());
        assert_eq!(record.body().protocol(PROTO), expected.as_ref());
        assert_eq!(
            app.record_expiries().await.unwrap().get(PROTO),
            ask.as_ref()
        );
        assert_eq!(record.expires_at(), deadline);
        assert_eq!(w.held(app.app_id()).as_ref(), Some(app.record()));
    }
}

#[tokio::test]
async fn test_own_record_lifetime_certificate_adoption_resolves_new_expiry() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let day = pubky_dispatch_core::records::DAY_MS;
    app.set_protocol_member_with_lifetime(PROTO, member(json!({"a": 1})), Some(day))
        .await
        .unwrap();
    let me = app.app_id();
    let old = app.cert().clone();
    w.clock.advance_ms(2 * day);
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
    list_renewal(&w, me, &old, &renewed);
    app.receive(None).await.unwrap();
    let record = record_of(&app);
    assert_eq!(record.cert().hash(), renewed.hash());
    assert_eq!(record.expires_at(), Some(record.updated_at() + day));
    assert!(record.trusted_until(86_400) > w.clock.now_ms());
    assert_eq!(w.published(me), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_lifetime_listed_certificate_re_signs_kept_change() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let day = pubky_dispatch_core::records::DAY_MS;
    let id = app.app_id();
    app.receive(None).await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    app.set_protocol_member_with_lifetime(PROTO, member(json!({"a": 1})), Some(day))
        .await
        .unwrap_err();
    assert!(app.state.pending_record.is_some());
    w.clock.advance_ms(2 * day);
    let renewed = super::flows::renew_listed(&w, &app);
    let later = AppRecord::sign(
        &app_keys("wallet"),
        AppRecordBody::new(&renewed, w.protocol.accepts(&renewed), w.clock.now_ms()),
    )
    .unwrap();
    delivers(&w, &later);
    for _ in 0..3 {
        w.clock.advance_ms(1000);
        if let Err(error) = app.receive(None).await {
            assert!(
                matches!(
                    error,
                    AppError::Dispatch(crate::error::ClientError::Dispatch {
                        code: ErrorCode::NotCurrent,
                        ..
                    })
                ),
                "{error:?}"
            );
        }
    }
    let record = record_of(&app);
    assert_eq!(record.cert().hash(), renewed.hash());
    assert_eq!(
        record.body().protocol(PROTO),
        member(json!({"a": 1})).as_ref()
    );
    assert_eq!(record.expires_at(), Some(record.updated_at() + day));
    assert!(record.trusted_until(86_400) > w.clock.now_ms());
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_lifetime_caps_after_reloading_a_shorter_identity_limit() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let day = pubky_dispatch_core::records::DAY_MS;
    let id = app.app_id();
    let mut other = w.load_publishing_on(w.store.clone(), id).await;
    w.next_doc(|body| body.record_max_age = Some(86_400));
    other.refresh_identity().await.unwrap();
    assert!(app.own_identity().record_max_age_ms() > day);
    app.request_reload();
    app.set_protocol_member_with_lifetime(PROTO, member(json!({"a": 1})), Some(30 * day))
        .await
        .unwrap();
    let record = record_of(&app);
    assert_eq!(app.own_identity().record_max_age_ms(), day);
    assert_eq!(record.expires_at(), Some(record.updated_at() + day));
    assert_eq!(w.published(id), Some(bytes_of(app.record())));
}

#[tokio::test]
async fn test_own_record_lifetime_cannot_advance_the_last_writable_timestamp() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let mut body = record_of(&app).body().clone();
    body.updated_at = pubky_dispatch_core::time::MAX_TIME_MS;
    app.state.record = AppRecord::sign(&app_keys("wallet"), body)
        .unwrap()
        .signed()
        .clone();
    let before = app.record().clone();
    let puts = w.app_puts();
    assert!(matches!(
        app.renew_record_with_lifetime(PROTO, None).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(app.record(), &before);
    assert_eq!(w.app_puts(), puts);
    assert!(app.state.pending_record.is_none());
}

#[tokio::test]
async fn test_own_record_unchanged_absolute_member_needs_no_new_timestamp() {
    let w = World::new();
    let mut app = w.join_publishing("wallet").await;
    let expiry = w.clock.now_ms() + 86_400_000;
    app.set_protocol_member(PROTO, member(json!({"a": 1})), Some(expiry))
        .await
        .unwrap();
    let before = app.record().clone();
    let id = app.app_id();
    drop(app);
    let clock = Arc::new(TestClock::new(w.clock.now_ms() - 60_000));
    let mut app = App::load(
        AppEnv { clock, ..w.env() },
        w.protocol.clone(),
        publishing(),
        id,
    )
    .await
    .unwrap();
    let reads = w.dispatch.lock().feed_reads;
    app.set_protocol_member(PROTO, member(json!({"a": 1})), Some(expiry))
        .await
        .unwrap();
    assert_eq!(app.record(), &before);
    assert_eq!(w.dispatch.lock().feed_reads, reads);
}

#[tokio::test]
async fn test_own_record_lifetime_unchanged_member_retries_pending_bytes() {
    for fault in [
        Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        },
        Fault::LoseAnswer {
            path: "/ops".into(),
        },
    ] {
        let w = World::new();
        let mut app = w.join_publishing("wallet").await;
        let day = pubky_dispatch_core::records::DAY_MS;
        w.clock.advance_ms(1_000);
        w.dispatch.fail_next(fault);
        app.set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 1 })), Some(day))
            .await
            .unwrap_err();
        let signed = app.record().clone();
        let policies = app.record_expiries().await.unwrap();
        assert!(app.state.pending_record.is_some());
        let id = app.app_id();
        drop(app);
        let mut app = w.load_publishing_on(w.store.clone(), id).await;
        w.clock.advance_ms(1_000);
        assert_eq!(
            app.set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 1 })), Some(2 * day),)
                .await
                .unwrap(),
            Publication::Published
        );
        assert_eq!(app.record(), &signed);
        assert_eq!(app.record_expiries().await.unwrap(), policies);
        assert!(app.state.pending_record.is_none());
        assert_eq!(w.held(id).as_ref(), Some(&signed));
        assert_eq!(w.published(id), Some(bytes_of(&signed)));
    }
}

#[tokio::test]
async fn test_own_record_lifetime_reassertion_delivers_after_unanswered_backup() {
    for fault in [
        Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        },
        Fault::LoseAnswer {
            path: "/ops".into(),
        },
    ] {
        let w = World::new();
        let mut app = w.join_publishing("wallet").await;
        let id = app.app_id();
        let day = pubky_dispatch_core::records::DAY_MS;
        w.clock.advance_ms(1_000);
        w.dispatch.fail_next(fault);
        app.set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 1 })), Some(day))
            .await
            .unwrap_err();
        let policies = app.record_expiries().await.unwrap();
        let backup = app.backup().await.unwrap();
        drop(app);
        let mut restored = restored_publishing(&w, &backup).await;
        assert!(restored.state.pending_record.is_none());
        restored.receive(None).await.unwrap();
        w.clock.advance_ms(1_000);
        assert_eq!(
            restored
                .set_protocol_member_with_lifetime(PROTO, member(json!({ "a": 1 })), Some(2 * day),)
                .await
                .unwrap(),
            Publication::Published
        );
        assert_eq!(w.held(id).as_ref(), Some(restored.record()));
        assert_eq!(w.published(id), Some(bytes_of(restored.record())));
        assert_eq!(restored.record_expiries().await.unwrap(), policies);
        let record = record_of(&restored);
        assert_eq!(record.expires_at(), Some(record.updated_at() + day));
    }
}

#[tokio::test]
async fn test_take_own_later_short_circuits_when_pending_record_is_set() {
    use crate::store::StoreHandle;

    let w = World::new();
    let mut app = w.join("wallet").await;
    w.clock.advance_ms(1_000);

    // Leave a pending local record change staged in memory and storage.
    edit_while_unreachable(&w, &mut app).await.unwrap_err();
    assert!(app.state.pending_record.is_some());

    // Build a distinct, valid, newer own record under the same certificate.
    let held = record_of(&app);
    let mut body = held.body().clone();
    body.updated_at = held.updated_at() + 10_000;
    let newer = AppRecord::sign(&app_keys("wallet"), body).unwrap();

    // Fail any `rmem` read so `take_own_later` errors if it reads edits before short-circuiting.
    let fault = Arc::new(FaultStore::new(
        Arc::clone(&w.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    fault.fail_get(crate::app::state::key::RECORD_MEMBERS.as_bytes(), 0);
    app.set_store(StoreHandle::inline(
        Arc::clone(&fault) as Arc<dyn StateStore>
    ));

    let mut tx = app.tx().unwrap();
    let waits = app.take_own_later(newer.signed(), &mut tx).await.unwrap();
    assert!(!waits);
    assert!(tx.is_empty());
    assert_eq!(fault.gets(), 0);
}
