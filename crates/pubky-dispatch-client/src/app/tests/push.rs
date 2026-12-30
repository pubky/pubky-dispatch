//! Push registration and the push extension's peek against the scripted Dispatch.

use std::sync::{Arc, Mutex};

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::http::{ErrorCode, sign_webhook, verify_webhook, webhook_body};

use super::gives_way::Holding;
use super::moves::w_load;
use super::providers::{
    NEXT, Router, freeze_for, join_on, join_with_world_store, next_key, publish_at,
};
use super::*;
use crate::app::push::Replacement;
use crate::app::{
    ApnsEnv, AppError, AppEvent, HttpPushRelay, MAX_DEVICE_TOKEN_BYTES, MAX_HANDLE_BYTES,
    MAX_RELAY_RESPONSE_BYTES, Peeked, PushAsk, PushCall, PushPlatform, PushRegistration, PushRelay,
    PushRelayError, PushTurn, Refusal,
};
use crate::error::TransportError;
use crate::store::StateStore;
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault};
use crate::transport::{BoxFuture, Transport};

pub(super) const RELAY: &str = "https://push.example/v1/hook";
const OTHER_RELAY: &str = "https://push.other.example/hook";

/// A registration a relay took: relay URL, device token, push key, handle.
type Taken = (String, String, [u8; 32], String);

/// A relay that binds a fresh handle to each registration it takes; `before` runs first.
#[derive(Default)]
pub(super) struct FakeRelay {
    /// The registrations taken, in order.
    taken: Mutex<Vec<Taken>>,
    before: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    answer: Mutex<Option<String>>,
    wait: bool,
    yield_once: bool,
    unavailable: bool,
}

impl FakeRelay {
    fn last(&self) -> Taken {
        self.taken.lock().unwrap().last().cloned().unwrap()
    }
}

impl PushRelay for FakeRelay {
    fn register(
        &self,
        relay_url: String,
        device_token: String,
        push_key: [u8; 32],
    ) -> BoxFuture<'_, Result<String, PushRelayError>> {
        if let Some(before) = self.before.lock().unwrap().take() {
            before();
        }
        let mut taken = self.taken.lock().unwrap();
        let handle = self
            .answer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| format!("handle-{}", taken.len()));
        taken.push((relay_url, device_token, push_key, handle.clone()));
        if self.unavailable {
            return Box::pin(async {
                Err(PushRelayError::Unavailable {
                    status: Some(503),
                    retry_after: None,
                    reason: "unavailable".into(),
                })
            });
        }
        if self.wait {
            return Box::pin(std::future::pending());
        }
        if self.yield_once {
            return Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(handle)
            });
        }
        Box::pin(async move { Ok(handle) })
    }
}

/// The relay's check of a webhook for `handle` (Dispatch wire 8.3 check 3): it verifies with
/// the push key the handle is bound to.
fn relay_accepts(relay: &FakeRelay, handle: &str, signed_by: &ed25519_dalek::SigningKey) -> bool {
    let Some((url, _, bound, _)) = relay
        .taken
        .lock()
        .unwrap()
        .iter()
        .find(|(_, _, _, h)| h == handle)
        .cloned()
    else {
        return false;
    };
    let body = webhook_body(handle, START, &[1; 16]);
    let signature = sign_webhook(signed_by, &url, &body).unwrap();
    verify_webhook(&bound, &url, &body, &signature).is_ok()
}

fn push_key_at(dispatch: &ScriptedDispatch, app: &[u8; 16]) -> ed25519_dalek::SigningKey {
    dispatch.lock().push.get(app).unwrap().key.clone()
}

/// Makes a push call that no turn was made of yet.
type NewCall = fn() -> PushCall;

/// Make the turns of `call` until it waits for the relay.
async fn until_relay(app: &mut App, mut call: PushCall) -> PushAsk {
    loop {
        match app.push_turn(call).await.unwrap() {
            PushTurn::Next(next) => call = next,
            PushTurn::Relay(ask) => return ask,
            PushTurn::Done(_) => panic!("the call didn't ask the relay"),
        }
    }
}

/// Make the turns left of `call`, which doesn't ask the relay again.
async fn last_turns(
    app: &mut App,
    mut call: PushCall,
) -> Result<Option<PushRegistration>, AppError> {
    loop {
        match app.push_turn(call).await? {
            PushTurn::Next(next) => call = next,
            PushTurn::Relay(_) => panic!("the call asked the relay again"),
            PushTurn::Done(registration) => return Ok(registration),
        }
    }
}

/// Make `turns` turns of `call`, with the relay asked in between: the call as it is held then, or
/// `None` if it ended before.
async fn held_after(
    app: &mut App,
    relay: &FakeRelay,
    mut call: PushCall,
    turns: usize,
) -> Option<PushCall> {
    for _ in 0..turns {
        call = match app.push_turn(call).await.unwrap() {
            PushTurn::Next(next) => next,
            PushTurn::Relay(ask) => ask.ask(relay).await.unwrap(),
            PushTurn::Done(_) => return None,
        };
    }
    Some(call)
}

/// A registration was refused, as its setting was removed or changed while it waited.
fn was_overtaken(result: &Result<Option<PushRegistration>, AppError>) -> bool {
    matches!(result, Err(AppError::Refused(Refusal::NotNow(why))) if why.contains("meanwhile"))
}

#[tokio::test]
async fn test_dropped_push_reloads_before_the_next_call() {
    use crate::store::{Fault as StoreFault, FaultStore};
    use futures_util::FutureExt;

    let w = World::new();
    let store = Arc::new(FaultStore::new(w.store.clone(), StoreFault::None));
    let router = Router::of(&w);
    let service = Holding::before(w.dispatch.transport());
    router.add_transport(ORIGIN, Arc::clone(&service) as Arc<dyn Transport>);
    let mut app = join_on(&w, &router, store.clone(), w.protocol.clone(), &[]).await;
    app.receive(None).await.unwrap();
    app.flush_cursor().await.unwrap();

    // Nothing of the app was under way while the relay was asked.
    let relay = FakeRelay {
        wait: true,
        ..FakeRelay::default()
    };
    assert!(
        app.register_push(&relay, RELAY, "device-1")
            .now_or_never()
            .is_none()
    );
    let key = relay.last().2;
    let reads = store.gets();
    app.flush_cursor().await.unwrap();
    assert_eq!(store.gets(), reads);

    // A request to the service was.
    service.hold("/push");
    assert!(
        app.register_push(&relay, RELAY, "device-1")
            .now_or_never()
            .is_none()
    );
    assert_eq!(relay.taken.lock().unwrap().len(), 1);
    assert_eq!(app.feed_wait(1).wait().await, crate::app::Woken::ReadNow);
    let reads = store.gets();
    app.flush_cursor().await.unwrap();
    assert!(store.gets() > reads);
    let reads = store.gets();
    app.flush_cursor().await.unwrap();
    assert_eq!(store.gets(), reads);
    let resumed = app
        .reregister_push(&FakeRelay::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resumed.push_key, key);
}

/// A turn makes one write at most. One that can change the handles goes in the same turn as the look
/// at the app's own entry, right after it (Dispatch spec 3.6).
#[tokio::test]
async fn test_push_turn_writes_once_and_right_after_its_look() {
    const START: &[&str] = &["PUT push"];
    const LOOK: &[&str] = &["GET directory"];
    const LOOK_AND_WRITE: &[&str] = &["GET directory", "PUT push"];
    let (_w, router, mut app) = join_with_world_store().await;
    let relay = FakeRelay::default();
    for (mut call, expected) in [
        // The start, the look before the relay is asked, and the handles.
        (
            PushCall::register(RELAY, "device-1"),
            vec![START, LOOK, LOOK_AND_WRITE],
        ),
        // A start that replaces a registration drops its handles.
        (
            PushCall::rotate(),
            vec![LOOK_AND_WRITE, LOOK, LOOK_AND_WRITE],
        ),
        (
            PushCall::register(OTHER_RELAY, "device-1"),
            vec![LOOK_AND_WRITE, LOOK, LOOK_AND_WRITE],
        ),
        (PushCall::reregister(), vec![&[]]),
        (PushCall::unregister(), vec![LOOK_AND_WRITE]),
    ] {
        let mut turns = Vec::new();
        loop {
            let before = router.log().len();
            let turn = app.push_turn(call).await.unwrap();
            let requests = router.log().split_off(before);
            turns.push(requests.iter().map(|r| in_short(r)).collect::<Vec<_>>());
            call = match turn {
                PushTurn::Next(next) => next,
                PushTurn::Relay(ask) => ask.ask(&relay).await.unwrap(),
                PushTurn::Done(_) => break,
            };
        }
        assert_eq!(turns, expected);
    }
}

/// The method of a logged request and the end of its path.
fn in_short(request: &str) -> String {
    let method = request.split(' ').next().unwrap();
    format!("{method} {}", request.rsplit('/').next().unwrap())
}

#[tokio::test]
async fn test_push_dropped_between_two_turns_resumes() {
    #[derive(Clone, Copy, PartialEq)]
    enum Call {
        Register,
        Rotate,
        Unregister,
    }
    for made in [Call::Register, Call::Rotate, Call::Unregister] {
        for turns in 0.. {
            let (w, router, mut app) = join_with_world_store().await;
            let me = app.app_id();
            let relay = FakeRelay::default();
            if made != Call::Register {
                app.register_push(&relay, RELAY, "device-1").await.unwrap();
            }
            let first = w.dispatch.push_of(&me).map(|(_, key, _)| key);
            let call = match made {
                Call::Register => PushCall::register(RELAY, "device-1"),
                Call::Rotate => PushCall::rotate(),
                Call::Unregister => PushCall::unregister(),
            };
            if held_after(&mut app, &relay, call, turns).await.is_none() {
                assert!(turns > 0);
                break;
            }
            drop(app);

            let mut app = App::load(
                router.env(&w, Arc::clone(&w.store) as Arc<dyn StateStore>),
                w.protocol.clone(),
                World::config(),
                me,
            )
            .await
            .unwrap();
            if made == Call::Unregister {
                app.unregister_push().await.unwrap();
                assert!(app.push_record().await.unwrap().is_none());
                assert!(w.dispatch.push_of(&me).unwrap().2.is_empty());
                continue;
            }
            // The device's token changed meanwhile.
            let registration = app.register_push(&relay, RELAY, "device-2").await.unwrap();
            assert_eq!(relay.last().1, "device-2", "after {turns} turns");
            let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
            assert_eq!(registration.push_key, key, "after {turns} turns");
            assert_eq!(handles, vec![relay.last().3], "after {turns} turns");
            // The first turn of a rotation replaces the push key.
            if made == Call::Rotate {
                assert_eq!(first != Some(key), turns > 0, "after {turns} turns");
            }
            // A repeated start minted nothing more.
            let minted = if made == Call::Rotate { 2 } else { 1 };
            assert!(w.dispatch.lock().minted <= minted, "after {turns} turns");
        }
    }
}

/// The user turns pushes off while the relay is asked, and it answers or fails afterwards. A
/// removal made again, as after any call that was interrupted, leaves it at that.
async fn removed_while_the_relay_answers(registered: bool, call: PushCall, fails: bool) {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    if registered {
        app.register_push(&relay, RELAY, "device-1").await.unwrap();
    }
    let ask = until_relay(&mut app, call).await;
    app.take_events();
    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));

    if fails {
        let relay = FakeRelay {
            unavailable: true,
            ..FakeRelay::default()
        };
        assert!(matches!(
            ask.ask(&relay).await,
            Err(AppError::PushRelay(PushRelayError::Unavailable { .. }))
        ));
    } else {
        let late = ask.ask(&relay).await.unwrap();
        let result = last_turns(&mut app, late).await;
        assert!(was_overtaken(&result), "{result:?}");
    }
    for _ in 0..2 {
        assert!(app.push_record().await.unwrap().is_none());
        assert!(app.reregister_push(&relay).await.unwrap().is_none());
        assert!(w.dispatch.push_of(&me).unwrap().2.is_empty());
        assert!(!has(&app.take_events(), |e| matches!(
            e,
            AppEvent::PushRegistered { .. }
        )));
        app.unregister_push().await.unwrap();
    }
}

#[tokio::test]
async fn test_push_removed_while_the_relay_answers_stays_removed() {
    for fails in [false, true] {
        for (registered, call) in [
            (false, PushCall::register(RELAY, "device-1")),
            (true, PushCall::register(RELAY, "device-2")),
            (true, PushCall::register(OTHER_RELAY, "device-1")),
            (true, PushCall::rotate()),
        ] {
            removed_while_the_relay_answers(registered, call, fails).await;
        }
    }
}

#[tokio::test]
async fn test_push_later_registration_stands() {
    // The first registration's relay answers before the second one's, or after that is set.
    for first_answers_last in [false, true] {
        let (w, _router, mut app) = join_with_world_store().await;
        let relay = FakeRelay::default();
        let first = until_relay(&mut app, PushCall::register(RELAY, "device-1")).await;
        let second = until_relay(&mut app, PushCall::register(RELAY, "device-2")).await;
        let mut first = Some(first.ask(&relay).await.unwrap());
        if !first_answers_last {
            let result = last_turns(&mut app, first.take().unwrap()).await;
            assert!(was_overtaken(&result), "{result:?}");
        }
        let second = second.ask(&relay).await.unwrap();
        let handle = relay.last().3;
        let set = last_turns(&mut app, second).await.unwrap();
        if let Some(first) = first {
            let result = last_turns(&mut app, first).await;
            assert!(was_overtaken(&result), "{result:?}");
        }
        assert!(set.is_some());
        assert_eq!(app.push_registration().await.unwrap(), set);
        let kept = app.push_record().await.unwrap().unwrap();
        assert_eq!(kept.device_token, "device-2");
        assert_eq!(w.dispatch.push_of(&app.app_id()).unwrap().2, vec![handle]);
    }
}

/// A registration held between any two turns ends without another request once its setting was
/// removed or its app follows a move: it doesn't come back, nor go on at the next service.
#[tokio::test]
async fn test_push_registration_held_while_its_setting_goes_ends() {
    /// The registration the app has when the call is made.
    #[derive(Clone, Copy, PartialEq)]
    enum Has {
        Nothing,
        Unfinished,
        Registered,
    }
    let calls: [(Has, NewCall); 4] = [
        (Has::Nothing, || PushCall::register(RELAY, "device-1")),
        (Has::Unfinished, PushCall::reregister),
        (Has::Registered, || {
            PushCall::register(OTHER_RELAY, "device-2")
        }),
        (Has::Registered, PushCall::rotate),
    ];
    for (has, make) in calls {
        for moves in [false, true] {
            for turns in 1.. {
                let (w, router, mut app) = join_with_world_store().await;
                let me = app.app_id();
                let relay = FakeRelay::default();
                if has == Has::Unfinished {
                    w.dispatch.fail_next(Fault::Unreachable {
                        path: "push".into(),
                        after: 0,
                    });
                }
                if has != Has::Nothing {
                    let made = app.register_push(&relay, RELAY, "device-1").await;
                    assert_eq!(made.is_ok(), has == Has::Registered);
                }
                // Loaded again, it looks at its own entry before its first write.
                drop(app);
                let mut app = w_load(&w, &router).await;
                let Some(call) = held_after(&mut app, &relay, make(), turns).await else {
                    assert!(turns > 1);
                    break;
                };

                let mut service = Arc::clone(&w.dispatch);
                if moves {
                    service = follow_a_move(&w, &router, &mut app).await.0;
                } else {
                    app.unregister_push().await.unwrap();
                }
                let (requests, asked) = (router.log().len(), relay.taken.lock().unwrap().len());
                let result = app.push_turn(call).await.map(|_| None);
                assert!(was_overtaken(&result), "after {turns} turns: {result:?}");
                assert_eq!(router.log().len(), requests);
                assert_eq!(relay.taken.lock().unwrap().len(), asked);
                assert!(service.push_of(&me).is_none_or(|held| held.2.is_empty()));
                assert_eq!(app.push_record().await.unwrap().is_some(), moves);
            }
        }
    }
}

#[tokio::test]
async fn test_push_registered_twice_at_once_answers_both() {
    let (w, _router, mut app) = join_with_world_store().await;
    let relay = FakeRelay::default();
    let first = until_relay(&mut app, PushCall::register(RELAY, "device-1")).await;
    let second = until_relay(&mut app, PushCall::register(RELAY, "device-1")).await;
    let first = first.ask(&relay).await.unwrap();
    let handle = relay.last().3;
    let set = last_turns(&mut app, first).await.unwrap();
    assert!(set.is_some());
    let second = second.ask(&relay).await.unwrap();
    assert_eq!(last_turns(&mut app, second).await.unwrap(), set);
    assert_eq!(w.dispatch.push_of(&app.app_id()).unwrap().2, vec![handle]);
}

#[tokio::test]
async fn test_push_starts_registers_with_the_relay_and_sets_the_handle() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    let registration = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let (url, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(url, RELAY);
    assert_eq!(registration.push_key, key);
    assert_eq!(registration.handles, 1);
    // The relay bound the handle to the push key the Dispatch minted.
    let (_, token, bound, handle) = relay.last();
    assert_eq!(token, "device-1");
    assert_eq!(bound, key);
    assert_eq!(handles, vec![handle.clone()]);
    assert!(relay_accepts(
        &relay,
        &handle,
        &push_key_at(&w.dispatch, &me)
    ));
    assert_eq!(app.push_registration().await.unwrap(), Some(registration));
}

async fn restored_pair(w: &World, relay: &FakeRelay) -> (App, App) {
    let mut old = w.join("wallet").await;
    old.receive(None).await.unwrap();
    old.register_push(relay, RELAY, "old").await.unwrap();
    let backup = old.backup().await.unwrap();
    let mut new = super::pause::restore_elsewhere(w, &backup).await;
    new.receive(None).await.unwrap();
    (old, new)
}

#[tokio::test]
async fn test_push_restored_registration_recovers_from_a_change_during_the_relay_call() {
    let w = World::new();
    let relay = FakeRelay::default();
    let (_old, mut new) = restored_pair(&w, &relay).await;
    let me = new.app_id();
    let dispatch = Arc::clone(&w.dispatch);
    *relay.before.lock().unwrap() = Some(Box::new(move || dispatch.rotate_push_behind(&me)));

    let registration = new.register_push(&relay, RELAY, "new").await.unwrap();
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(registration.push_key, key);
    assert_eq!(handles, vec![relay.last().3]);

    // A start without a local registration still protects against a delayed
    // removal after this device disables and enables pushes (Dispatch spec 9).
    new.unregister_push().await.unwrap();
    let again = new.register_push(&relay, RELAY, "new").await.unwrap();
    assert_ne!(again.push_key, key);
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, again.push_key);
}

#[tokio::test]
async fn test_push_restore_keeps_a_shared_registration() {
    for synced in [false, true] {
        let w = World::new();
        let relay = FakeRelay::default();
        let (old, mut new) = restored_pair(&w, &relay).await;
        let shared = old.push_handles().await.unwrap().unwrap();
        let key = shared.push_key;
        if synced {
            new.take_device_push_handles(shared).await.unwrap();
        } else {
            new.set_multi_device(true).await.unwrap();
        }

        new.register_push(&relay, RELAY, "new").await.unwrap();
        let (_, current, handles) = w.dispatch.push_of(&new.app_id()).unwrap();
        assert_eq!(current, key);
        assert_eq!(relay.last().2, key);
        assert!(handles.contains(&relay.last().3));
        if synced {
            assert_eq!(handles.len(), 2);
            assert!(handles.contains(&relay.taken.lock().unwrap()[0].3));
        }
    }
}

#[tokio::test]
async fn test_push_takeover_retry_observes_device_sync() {
    for landed in [false, true] {
        let w = World::new();
        let relay = FakeRelay::default();
        let (old, mut new) = restored_pair(&w, &relay).await;
        let shared = old.push_handles().await.unwrap().unwrap();
        let previous = shared.push_key;
        let other = relay.last().3;
        // Let discovery through, then interrupt the replacement itself.
        w.dispatch.fail_next(if landed {
            Fault::LoseAnswerAfter {
                path: "push".into(),
                after: 1,
            }
        } else {
            Fault::Unreachable {
                path: "push".into(),
                after: 1,
            }
        });
        assert!(matches!(
            new.register_push(&relay, RELAY, "new").await,
            Err(AppError::Transport(_))
        ));
        let current = w.dispatch.push_of(&new.app_id()).unwrap().1;
        assert_eq!(current != previous, landed);
        new.take_device_push_handles(shared).await.unwrap();
        let registration = new.reregister_push(&relay).await.unwrap().unwrap();
        assert_eq!(registration.push_key, current);
        let (_, key, handles) = w.dispatch.push_of(&new.app_id()).unwrap();
        assert_eq!(key, current);
        assert_eq!(relay.last().2, current);
        if landed {
            assert_eq!(handles, vec![relay.last().3]);
        } else {
            assert_eq!(handles, vec![relay.last().3, other]);
        }
    }
}

/// Device sync that shares the push key between two turns makes a restored app's takeover
/// unnecessary: the key stays, and the other device's handle with it (Dispatch spec 9 step 1).
#[tokio::test]
async fn test_push_device_sync_between_two_turns_ends_the_takeover() {
    let w = World::new();
    let relay = FakeRelay::default();
    let (old, mut new) = restored_pair(&w, &relay).await;
    let me = new.app_id();
    let shared = old.push_handles().await.unwrap().unwrap();
    let key = shared.push_key;
    let other = relay.last().3;
    // The start finds the other device's registration: the next one is to take it over.
    let call = PushCall::register(RELAY, "new");
    let call = held_after(&mut new, &relay, call, 1).await.unwrap();
    let kept = new.push_record().await.unwrap().unwrap();
    assert!(matches!(kept.replacing, Some(Replacement::Takeover(_))));
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, key);

    new.take_device_push_handles(shared).await.unwrap();
    let ask = until_relay(&mut new, call).await;
    let set = last_turns(&mut new, ask.ask(&relay).await.unwrap()).await;
    assert_eq!(set.unwrap().unwrap().push_key, key);
    let (_, current, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(current, key);
    assert_eq!(handles, vec![relay.last().3, other]);
}

#[tokio::test]
async fn test_push_takeover_retry_respects_device_mode_and_explicit_replacements() {
    for request in [None, Some(RELAY), Some(OTHER_RELAY)] {
        let w = World::new();
        let relay = FakeRelay::default();
        let (old, mut new) = restored_pair(&w, &relay).await;
        let shared = old.push_handles().await.unwrap().unwrap();
        let key = shared.push_key;
        w.dispatch.fail_next(Fault::Unreachable {
            path: "push".into(),
            after: 1,
        });
        assert!(matches!(
            new.register_push(&relay, RELAY, "new").await,
            Err(AppError::Transport(_))
        ));
        new.set_multi_device(true).await.unwrap();
        if request.is_some() {
            new.take_device_push_handles(shared).await.unwrap();
        }
        let registration = match request {
            None => new.register_push(&relay, RELAY, "new").await,
            Some(RELAY) => new.rotate_push_key(&relay).await,
            Some(url) => new.register_push(&relay, url, "new").await,
        }
        .unwrap();
        assert_eq!(registration.relay_url, request.unwrap_or(RELAY));
        assert_eq!(registration.push_key != key, request.is_some());
    }
}

#[tokio::test]
async fn test_push_old_copy_cannot_replace_or_refresh_a_shared_registration() {
    for url in [None, Some(RELAY), Some(OTHER_RELAY)] {
        let w = World::new();
        let relay = FakeRelay::default();
        let (mut old, mut new) = restored_pair(&w, &relay).await;
        let shared = old.push_handles().await.unwrap().unwrap();
        new.take_device_push_handles(shared).await.unwrap();
        new.register_push(&relay, RELAY, "new").await.unwrap();
        let active = w.dispatch.push_of(&new.app_id()).unwrap();
        assert_eq!(active.2.len(), 2);
        let result = match url {
            None => old.rotate_push_key(&relay).await,
            Some(url) => old.register_push(&relay, url, "old").await,
        };
        assert!(matches!(result, Err(AppError::Refused(Refusal::Paused))));
        assert_eq!(w.dispatch.push_of(&new.app_id()).unwrap(), active);
        assert_eq!(relay.taken.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn test_push_old_copy_pauses_if_restore_finishes_during_the_relay_call() {
    use futures_util::FutureExt;

    let w = World::new();
    let relay = FakeRelay::default();
    let mut old = w.join("wallet").await;
    old.receive(None).await.unwrap();
    old.register_push(&relay, RELAY, "old").await.unwrap();
    let shared = old.push_handles().await.unwrap().unwrap();
    let backup = old.backup().await.unwrap();
    let delayed = FakeRelay {
        yield_once: true,
        ..FakeRelay::default()
    };
    let mut refresh = Box::pin(old.register_push(&delayed, RELAY, "refresh"));
    assert!(refresh.as_mut().now_or_never().is_none());
    assert_eq!(delayed.last().2, shared.push_key);

    let mut new = super::pause::restore_elsewhere(&w, &backup).await;
    new.receive(None).await.unwrap();
    new.take_device_push_handles(shared).await.unwrap();
    new.register_push(&relay, RELAY, "new").await.unwrap();
    let active = w.dispatch.push_of(&new.app_id()).unwrap();
    assert!(matches!(
        refresh.await,
        Err(AppError::Refused(Refusal::Paused))
    ));
    assert_eq!(w.dispatch.push_of(&new.app_id()).unwrap(), active);
}

/// A push call of an app that another copy took over is refused and leaves that copy's registration
/// as it is, at whichever turn it was held meanwhile. That holds for an app that stays open and for
/// one loaded again, and also if both copies hold the same push key, where the service answers no
/// `409 conflict` (Dispatch spec 3.6, 9).
#[tokio::test]
async fn test_push_call_held_while_a_restored_copy_registers_is_refused() {
    let calls: [(&str, NewCall); 4] = [
        ("remove", PushCall::unregister),
        ("rotate", PushCall::rotate),
        ("relay", || PushCall::register(OTHER_RELAY, "old")),
        ("refresh", || PushCall::register(RELAY, "refresh")),
    ];
    for (name, make) in calls {
        for (shared, loaded) in [(false, false), (false, true), (true, false), (true, true)] {
            for turns in 0.. {
                let case = format!("{name}, shared: {shared}, loaded: {loaded}, turns: {turns}");
                let w = World::new();
                let relay = FakeRelay::default();
                let mut old = w.join("wallet").await;
                let me = old.app_id();
                old.receive(None).await.unwrap();
                old.register_push(&relay, RELAY, "old").await.unwrap();
                let backup = old.backup().await.unwrap();
                let Some(call) = held_after(&mut old, &relay, make(), turns).await else {
                    assert!(turns > 0);
                    break;
                };
                if loaded {
                    drop(old);
                    old = w.load(me).await;
                }
                old.take_events();
                let kept = old.push_record().await.unwrap();

                let mut new = super::pause::restore_elsewhere(&w, &backup).await;
                new.receive(None).await.unwrap();
                let (url, push_key, handles) = w.dispatch.push_of(&me).unwrap();
                if shared {
                    let others = crate::app::PushHandles { push_key, handles };
                    new.take_device_push_handles(others).await.unwrap();
                }
                new.register_push(&relay, &url, "new").await.unwrap();
                let active = w.dispatch.push_of(&me).unwrap();
                assert_eq!(active.1 == push_key, shared, "{case}");
                assert!(active.2.contains(&relay.last().3), "{case}");

                let result = last_turns(&mut old, call).await;
                assert_eq!(w.dispatch.push_of(&me).unwrap(), active, "{case}");
                assert!(
                    matches!(result, Err(AppError::Refused(Refusal::Paused))),
                    "{case}: {result:?}"
                );
                assert!(old.pause().is_some(), "{case}");
                assert!(old.take_events().iter().all(|e| !matches!(
                    e,
                    AppEvent::PushRegistered { .. } | AppEvent::PushRemoved
                )));
                if name == "remove" {
                    assert!(old.push_record().await.unwrap() == kept, "{case}");
                }
            }
        }
    }
}

/// Where the service shows the app no entry to look at, a push call gets its answer to the
/// write, and doesn't look again and again.
#[tokio::test]
async fn test_push_call_ends_where_the_service_shows_no_entry() {
    for (look, write) in [
        (ErrorCode::CertExpired, ErrorCode::NotCurrent),
        (ErrorCode::NotCurrent, ErrorCode::CertExpired),
    ] {
        let w = World::new();
        let relay = FakeRelay::default();
        let mut app = w.join("wallet").await;
        app.receive(None).await.unwrap();
        app.register_push(&relay, RELAY, "device-1").await.unwrap();
        for (path, code) in [("directory", look), ("push", write)] {
            w.dispatch.fail_next(Fault::Error {
                path: path.into(),
                code,
                current: json!(null),
            });
        }
        let refused = app.push_turn(PushCall::rotate()).await.unwrap_err();
        assert_eq!(refused.code(), Some(write), "{refused:?}");
    }
}

/// A look that the service doesn't answer ends the call: the write it was for isn't sent, and the
/// turn waits for no second request.
#[tokio::test]
async fn test_push_call_ends_when_its_look_gets_no_answer() {
    for make in [PushCall::rotate as NewCall, PushCall::unregister] {
        let (w, router, mut app) = join_with_world_store().await;
        let relay = FakeRelay::default();
        app.register_push(&relay, RELAY, "device-1").await.unwrap();
        let active = w.dispatch.push_of(&app.app_id()).unwrap();
        w.dispatch.fail_next(Fault::Unanswered {
            path: "directory".into(),
            after: 0,
        });
        let before = router.log().len();
        let result = app.push_turn(make()).await;
        assert!(matches!(result, Err(AppError::Transport(_))), "{result:?}");
        assert_eq!(router.log().len(), before + 1);
        assert_eq!(w.dispatch.push_of(&app.app_id()).unwrap(), active);
        assert!(app.push_registration().await.unwrap().is_some());
    }
}

#[tokio::test]
async fn test_push_unregister_on_the_old_device_preserves_the_restored_devices_handle() {
    let w = World::new();
    let mut old = w.join("wallet").await;
    old.receive(None).await.unwrap();
    let relay = FakeRelay::default();
    let first = old.register_push(&relay, RELAY, "old").await.unwrap();
    let backup = old.backup().await.unwrap();
    let mut new = super::pause::restore_elsewhere(&w, &backup).await;
    new.receive(None).await.unwrap();
    new.register_push(&relay, RELAY, "new").await.unwrap();
    let (_, _, key, handle) = relay.last();

    // A removal that was already on the wire when the new copy registered.
    let (code, _) = put_raw(&old, RELAY, &[], Some(first.push_key), None)
        .await
        .unwrap_err();
    assert_eq!(code, ErrorCode::Conflict);

    // The old copy hasn't read its feed since the restore.
    assert!(old.pause().is_none());
    let result = old.unregister_push().await;
    let (_, current, handles) = w.dispatch.push_of(&new.app_id()).unwrap();
    assert_eq!(handles, vec![handle]);
    assert_eq!(current, key);
    assert!(matches!(result, Err(AppError::Refused(Refusal::Paused))));
}

#[tokio::test]
async fn test_push_interrupted_start_cannot_replace_the_restored_devices_registration() {
    let w = World::new();
    let mut old = w.join("wallet").await;
    old.receive(None).await.unwrap();
    let backup = old.backup().await.unwrap();
    let relay = FakeRelay::default();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "push".into(),
    });
    assert!(old.register_push(&relay, RELAY, "old").await.is_err());
    let previous = w.dispatch.push_of(&old.app_id()).unwrap().1;
    let mut new = super::pause::restore_elsewhere(&w, &backup).await;
    new.receive(None).await.unwrap();
    new.register_push(&relay, RELAY, "new").await.unwrap();
    let active = w.dispatch.push_of(&new.app_id()).unwrap();
    assert_ne!(active.1, previous);

    assert!(matches!(
        old.reregister_push(&relay).await,
        Err(AppError::Refused(Refusal::Paused))
    ));
    assert_eq!(w.dispatch.push_of(&new.app_id()).unwrap(), active);
}

#[tokio::test]
async fn test_push_sets_the_handles_merged_with_the_other_devices() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    // Another device registered first, under the push key both share.
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let (_, key, _) = w.dispatch.push_of(&me).unwrap();
    let theirs = crate::app::PushHandles {
        push_key: key,
        handles: vec!["their-handle".into()],
    };
    app.take_device_push_handles(theirs).await.unwrap();
    // This device's new handle goes with the other device's: the list replaces the one the
    // service holds (Dispatch wire 8.1).
    relay.answer.lock().unwrap().replace("my-handle".into());
    let registration = app.register_push(&relay, RELAY, "device-2").await.unwrap();
    assert_eq!(registration.handles, 2);
    let (_, _, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(
        handles,
        vec!["my-handle".to_owned(), "their-handle".to_owned()]
    );
    let mine = app.push_handles().await.unwrap().unwrap();
    assert_eq!(mine.push_key, key);
    assert_eq!(mine.handles, vec!["my-handle".to_owned()]);
    assert_eq!(format!("{mine:?}"), "PushHandles(1 handles)");
}

#[tokio::test]
async fn test_push_leaves_out_handles_of_another_push_key_or_too_many() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    let stale = crate::app::PushHandles {
        push_key: [9; 32],
        handles: vec!["stale-handle".into()],
    };
    app.take_device_push_handles(stale).await.unwrap();
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let (_, _, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(handles.len(), 1);
    let too_many = crate::app::PushHandles {
        push_key: [9; 32],
        handles: (0..8).map(|i| format!("h{i}")).collect(),
    };
    assert!(matches!(
        app.take_device_push_handles(too_many).await.unwrap_err(),
        AppError::Refused(Refusal::Usage(_))
    ));
}

#[tokio::test]
async fn test_push_start_again_keeps_the_registration() {
    let (w, _router, mut app) = join_with_world_store().await;
    let relay = FakeRelay::default();
    let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let again = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    assert_eq!(first.push_key, again.push_key);
    assert_eq!(w.dispatch.lock().minted, 1);
}

#[tokio::test]
async fn test_push_rotation_names_the_key_it_replaces() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let old_handle = relay.last().3;
    let rotated = app.rotate_push_key(&relay).await.unwrap();
    assert_ne!(rotated.push_key, first.push_key);
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(key, rotated.push_key);
    let new_handle = relay.last().3;
    assert_eq!(handles, vec![new_handle.clone()]);
    // The old handle is bound to the old key: the new key's webhooks don't verify for it.
    let now_signing = push_key_at(&w.dispatch, &me);
    assert!(!relay_accepts(&relay, &old_handle, &now_signing));
    assert!(relay_accepts(&relay, &new_handle, &now_signing));
}

#[tokio::test]
async fn test_push_rotation_after_a_lost_answer_takes_the_current_key() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "push".into(),
    });
    assert!(matches!(
        app.rotate_push_key(&relay).await.unwrap_err(),
        AppError::Transport(_)
    ));
    // The rotation took: a retry naming the old key gets `409 conflict` with the new one.
    let rotated = app.rotate_push_key(&relay).await.unwrap();
    assert_ne!(rotated.push_key, first.push_key);
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, rotated.push_key);
    assert_eq!(w.dispatch.lock().minted, 2);
}

#[tokio::test]
async fn test_push_moves_to_another_relay() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let moved = app
        .register_push(&relay, OTHER_RELAY, "device-1")
        .await
        .unwrap();
    assert_ne!(moved.push_key, first.push_key);
    let (url, key, _) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(url, OTHER_RELAY);
    assert_eq!(key, moved.push_key);
}

#[tokio::test]
async fn test_push_start_for_another_relays_registration_names_it() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    // Another device of the app registered for another relay; this device holds nothing.
    let relay = FakeRelay::default();
    let held = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
    w.dispatch.lock().push.insert(
        me,
        crate::testing::PushReg {
            relay_url: OTHER_RELAY.into(),
            key: held.clone(),
            handles: vec!["other-device".into()],
        },
    );
    let registration = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let (url, key, _) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(url, RELAY);
    assert_eq!(key, registration.push_key);
    assert_ne!(key, held.verifying_key().to_bytes());
}

#[tokio::test]
async fn test_push_handles_conflict_starts_again() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    // While this device registers with the relay, another rotates the registration: the
    // handles name a key that isn't current.
    let dispatch = Arc::clone(&w.dispatch);
    *relay.before.lock().unwrap() = Some(Box::new(move || dispatch.rotate_push_behind(&me)));
    let registration = app.rotate_push_key(&relay).await.unwrap();
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(registration.push_key, key);
    assert_eq!(handles, vec![relay.last().3]);
}

/// A replacement that the service answers with the push key it should have replaced replaced
/// nothing: neither a rotation nor a removal takes it as done (Dispatch wire 8.1).
#[tokio::test]
async fn test_push_replacement_answered_with_the_replaced_key_is_refused() {
    for removes in [false, true] {
        let (w, router, mut app) = join_with_world_store().await;
        let relay = FakeRelay::default();
        let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
        let mut removal = PushCall::unregister();
        if removes {
            // The registration is still for the relay that an interrupted call was to leave: the
            // removal replaces it once the service refused to clear it for the other one.
            w.dispatch.fail_next(Fault::Unreachable {
                path: "push".into(),
                after: 0,
            });
            let moved = app.register_push(&relay, OTHER_RELAY, "device-1").await;
            moved.unwrap_err();
            let writes = || router.log().iter().filter(|r| r.ends_with("/push")).count();
            let before = writes();
            while writes() == before {
                let PushTurn::Next(next) = app.push_turn(removal).await.unwrap() else {
                    panic!("the removal didn't go on");
                };
                removal = next;
            }
        }
        app.take_events();
        w.dispatch.fail_next(Fault::Replace {
            path: "push".into(),
            member: "push_key".into(),
            value: json!(b64(&first.push_key)),
        });
        let result = if removes {
            last_turns(&mut app, removal).await
        } else {
            app.rotate_push_key(&relay).await.map(Some)
        };
        assert!(
            matches!(result, Err(AppError::InvalidData(_))),
            "{result:?}"
        );
        assert!(app.push_record().await.unwrap().is_some());
        assert!(app.take_events().is_empty());
    }
}

#[tokio::test]
async fn test_push_refuses_a_relay_url_or_handle_it_doesnt_keep() {
    let (_w, _router, mut app) = join_with_world_store().await;
    let relay = FakeRelay::default();
    for url in [
        "http://push.example/hook",
        "https://push.example:8443/hook",
        "https://user@push.example/hook",
    ] {
        let error = app
            .register_push(&relay, url, "device-1")
            .await
            .unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{url}: {error:?}"
        );
    }
    *relay.answer.lock().unwrap() = Some(String::new());
    let error = app
        .register_push(&relay, RELAY, "device-1")
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    assert!(app.push_registration().await.unwrap().is_none());
}

/// Move the account of `app` to another service, which the app follows at its next read. That
/// service, and what the app's read of the earlier one reported.
async fn move_away(
    w: &World,
    router: &Router,
    app: &mut App,
) -> (Arc<ScriptedDispatch>, Vec<AppEvent>) {
    let key = next_key();
    w.dispatch.freeze(&freeze_for(w, &key, 2)).unwrap();
    let next = w.dispatch.import_into(key.to_bytes());
    router.add(NEXT, &next);
    let events = app.receive(None).await.unwrap().events;
    let inbox = Inbox::new(NEXT, key.verifying_key().to_bytes());
    publish_at(w, &next, inbox, 2, None);
    (next, events)
}

/// `app` follows a move of the account to another service. That service, and what the app's reads
/// reported.
async fn follow_a_move(
    w: &World,
    router: &Router,
    app: &mut App,
) -> (Arc<ScriptedDispatch>, Vec<AppEvent>) {
    let (next, mut events) = move_away(w, router, app).await;
    events.extend(app.receive(None).await.unwrap().events);
    (next, events)
}

/// How often `events` say that the registration was removed.
fn removals(events: &[AppEvent]) -> usize {
    let removed = events.iter().filter(|e| matches!(e, AppEvent::PushRemoved));
    removed.count()
}

/// A move between two turns of a rotation ends the registration that the rotation replaces, or
/// the one it started: the host is told, also when only a `409 conflict` named the new key.
#[tokio::test]
async fn test_push_rotation_overtaken_by_a_move_reports_the_removal() {
    for answer_lost in [false, true] {
        let (w, router, mut app) = join_with_world_store().await;
        let relay = FakeRelay::default();
        let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
        if answer_lost {
            w.dispatch.fail_next(Fault::LoseAnswer {
                path: "push".into(),
            });
            app.rotate_push_key(&relay).await.unwrap_err();
        }
        app.take_events();
        // The start that replaces the registration.
        let call = held_after(&mut app, &relay, PushCall::rotate(), 1).await;
        let now = w.dispatch.push_of(&app.app_id()).unwrap().1;
        assert_ne!(now, first.push_key);
        let kept = app.push_record().await.unwrap().unwrap().push_key;
        assert_eq!(kept, (!answer_lost).then_some(now));

        let (_next, events) = follow_a_move(&w, &router, &mut app).await;
        assert_eq!(removals(&events), 1);
        let result = last_turns(&mut app, call.unwrap()).await;
        assert!(was_overtaken(&result), "{result:?}");
        let set = app.reregister_push(&relay).await.unwrap().unwrap();
        assert_ne!(set.push_key, now);
        assert_eq!(removals(&app.take_events()), 0);
    }
}

/// A removal while the app is still going over to the next service reports, once, the registration
/// that an interrupted rotation was to replace.
#[tokio::test]
async fn test_push_removal_during_a_move_reports_an_interrupted_rotation() {
    let w = World::new();
    let router = Router::of(&w);
    let store = Arc::clone(&w.store) as Arc<dyn StateStore>;
    let lists = [Permission::ListsRead];
    let mut app = join_on(&w, &router, store, w.protocol.clone(), &lists).await;
    let relay = FakeRelay::default();
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    w.dispatch.fail_next(Fault::Unreachable {
        path: "push".into(),
        after: 0,
    });
    app.rotate_push_key(&relay).await.unwrap_err();
    let (next, _) = move_away(&w, &router, &mut app).await;
    // The app follows the next service, but its comparison of the lists there fails.
    next.fail_next(Fault::Unreachable {
        path: "allow".into(),
        after: 0,
    });
    app.receive(None).await.unwrap_err();
    let kept = app.push_record().await.unwrap().unwrap();
    assert!(kept.push_key.is_none() && kept.replacing.is_some());

    app.take_events();
    app.unregister_push().await.unwrap();
    assert_eq!(removals(&app.take_events()), 1);
    let events = app.receive(None).await.unwrap().events;
    assert_eq!(removals(&events), 0);
}

#[tokio::test]
async fn test_push_registers_again_after_a_move() {
    let (w, router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();
    let before = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let ask = until_relay(&mut app, PushCall::register(RELAY, "device-1")).await;
    let (next, events) = follow_a_move(&w, &router, &mut app).await;
    assert_eq!(removals(&events), 1);
    assert!(app.push_registration().await.unwrap().is_none());
    // A relay's answer to the registration at the earlier service comes too late.
    let late = ask.ask(&relay).await.unwrap();
    let result = last_turns(&mut app, late).await;
    assert!(was_overtaken(&result), "{result:?}");
    assert!(app.push_handles().await.unwrap().is_none());
    assert!(next.push_of(&me).is_none());
    // The next service mints a new push key; the device registers again under it.
    let after = app.reregister_push(&relay).await.unwrap().unwrap();
    assert_ne!(after.push_key, before.push_key);
    assert_eq!(next.push_of(&me).unwrap().1, after.push_key);
    assert_eq!(relay.last().2, after.push_key);
    // Nothing more to do.
    assert_eq!(
        app.reregister_push(&relay).await.unwrap().unwrap().push_key,
        after.push_key
    );
}

#[tokio::test]
async fn test_push_crash_at_each_commit_point_resumes() {
    let counting = Arc::new(crate::store::FaultStore::new(
        Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
        crate::store::Fault::None,
    ));
    let w = World::new();
    let router = Router::of(&w);
    let mut app = join_on(
        &w,
        &router,
        Arc::clone(&counting) as Arc<dyn StateStore>,
        w.protocol.clone(),
        &[],
    )
    .await;
    let joined = counting.commits();
    app.register_push(&FakeRelay::default(), RELAY, "device-1")
        .await
        .unwrap();
    let commits = counting.commits() - joined;
    assert!(commits >= 4, "the registration commits {commits} times");
    for stop_after in [false, true] {
        for n in 1..=commits {
            let inner = Arc::new(MemoryStore::new());
            let w = World::new();
            let router = Router::of(&w);
            let app = join_on(
                &w,
                &router,
                Arc::clone(&inner) as Arc<dyn StateStore>,
                w.protocol.clone(),
                &[],
            )
            .await;
            let me = app.app_id();
            let fault = Arc::new(crate::store::FaultStore::new(
                Arc::clone(&inner) as Arc<dyn StateStore>,
                if stop_after {
                    crate::store::Fault::StopAfter(n)
                } else {
                    crate::store::Fault::StopBefore(n)
                },
            ));
            let relay = FakeRelay::default();
            let mut crashed = App::load(
                router.env(&w, Arc::clone(&fault) as Arc<dyn StateStore>),
                w.protocol.clone(),
                World::config(),
                me,
            )
            .await
            .unwrap();
            assert!(
                crashed
                    .register_push(&relay, RELAY, "device-1")
                    .await
                    .is_err()
            );
            assert!(fault.stopped());
            let mut app = App::load(
                router.env(&w, Arc::clone(&inner) as Arc<dyn StateStore>),
                w.protocol.clone(),
                World::config(),
                me,
            )
            .await
            .unwrap();
            let registration = match app.reregister_push(&relay).await.unwrap() {
                Some(registration) => registration,
                None => app.register_push(&relay, RELAY, "device-1").await.unwrap(),
            };
            let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
            assert_eq!(registration.push_key, key, "commit {n} ({stop_after})");
            assert_eq!(handles, vec![relay.last().3], "commit {n} ({stop_after})");
            // A retried start minted nothing new.
            assert_eq!(w.dispatch.lock().minted, 1, "commit {n} ({stop_after})");
        }
    }
}

// -------------------------------------------------------------------------------------
// The push extension's peek (Dispatch spec 9 step 5)

/// Every record of the app's namespace.
fn snapshot(store: &MemoryStore, app: &[u8; 16]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let ns = crate::store::client_namespace(app);
    store.scan(&ns, b"", None, u32::MAX).unwrap()
}

#[tokio::test]
async fn test_peek_shows_a_note_and_changes_nothing() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    // Bob's identity.json is held fresh once a first note was read.
    w.note(me, "first");
    app.receive_known(None).await.unwrap();
    let (seq, message) = w.note(me, "second");
    let before = snapshot(&w.store, &me);
    let cursor = app.cursor();
    let report = app.peek().await.unwrap();
    assert!(report.chain_verified);
    match report.items.as_slice() {
        [
            Peeked::Show {
                seq: s,
                sender,
                message: m,
            },
        ] => {
            assert_eq!(*s, seq);
            assert_eq!(*sender, w.bob.public());
            assert_eq!(m.msg_id, message.msg_id);
        }
        other => panic!("{other:?}"),
    }
    // Nothing committed, nothing changed: the cursor, the chain view, the rotation.
    assert_eq!(snapshot(&w.store, &me), before);
    assert_eq!(app.cursor(), cursor);
    // The read processes it after.
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageReceived { seq: s, .. } if *s == seq
    )));
}

#[tokio::test]
async fn test_peek_without_a_fresh_sender_copy_is_generic() {
    let (w, _router, app) = join_with_world_store().await;
    let me = app.app_id();
    // No copy of bob's identity.json held: the peek fetches none.
    let seq = w.note(me, "hello").0;
    let report = app.peek().await.unwrap();
    assert_eq!(report.items, vec![Peeked::Generic { seq }]);
}

#[tokio::test]
async fn test_peek_of_a_body_the_protocol_refuses_is_generic() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    w.note(me, "first");
    app.receive_known(None).await.unwrap();
    // Signed by bob's current app, with a number where the kind needs text.
    let (seq, _) = w
        .dispatch
        .send(
            &w.bob,
            &w.bob_keys,
            &w.bob_cert,
            "sample.note",
            json!({ "text": 42 }),
            &[me],
        )
        .unwrap();
    let before = snapshot(&w.store, &me);
    let report = app.peek().await.unwrap();
    assert_eq!(report.items, vec![Peeked::Generic { seq }]);
    assert_eq!(snapshot(&w.store, &me), before);
    // The read drops it at check 10, as the peek judged it.
    let report = app.receive_known(None).await.unwrap();
    assert!(has(&report.events, |e| matches!(
        e,
        AppEvent::MessageDropped { seq: s, check: 10, .. } if *s == seq
    )));
}

#[tokio::test]
async fn test_peek_of_a_processed_message_shows_nothing() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let (_, message) = w.note(me, "once");
    app.receive_known(None).await.unwrap();
    // Bob re-sends the same signed message.
    let plaintext = message.sign(&w.bob_keys).unwrap();
    w.dispatch
        .send_plaintext(w.bob.public(), &w.bob_cert, &plaintext, &[me])
        .unwrap();
    let report = app.peek().await.unwrap();
    assert!(report.items.is_empty(), "{:?}", report.items);
}

#[tokio::test]
async fn test_peek_on_a_chain_that_doesnt_verify_is_generic_and_raises_nothing() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let phone = w.other_app("phone", &[Permission::ListsManage]);
    w.note(me, "first");
    app.receive(None).await.unwrap();
    let verified = w.dispatch.tip_seq();
    // The service rolls back its chain and forks it.
    w.dispatch.roll_back_to(verified - 1);
    w.dispatch
        .app_op(
            &phone,
            pubky_dispatch_core::ops::OpKind::DenyPut { pubky: [5; 32] },
        )
        .unwrap();
    let seq = w.note(me, "second").0;
    let before = snapshot(&w.store, &me);
    let report = app.peek().await.unwrap();
    assert!(!report.chain_verified);
    assert_eq!(report.items, vec![Peeked::Generic { seq }]);
    // The peek raised no alarm and kept none: the next read does.
    assert!(app.alarm().is_none());
    assert_eq!(snapshot(&w.store, &me), before);
}

#[tokio::test]
async fn test_push_registration_and_its_turns_debug_shows_no_key_or_token() {
    let registration = PushRegistration {
        relay_url: RELAY.into(),
        push_key: [7; 32],
        handles: 1,
    };
    assert_eq!(format!("{registration:?}"), "PushRegistration(1 handles)");

    let (_w, _router, mut app) = join_with_world_store().await;
    let call = PushCall::register(RELAY, "device-1");
    assert_eq!(format!("{:?}", PushTurn::Next(call)), "Next(PushCall)");
    let ask = until_relay(&mut app, PushCall::register(RELAY, "device-1")).await;
    assert_eq!(format!("{:?}", PushTurn::Relay(ask)), "Relay(PushAsk)");
}

/// `PUT /push` sent as the app, straight to the scripted Dispatch: the answer, or the error
/// code and `current`.
async fn put_raw(
    app: &App,
    relay: &str,
    handles: &[&str],
    push_key: Option<[u8; 32]>,
    replaces: Option<[u8; 32]>,
) -> Result<crate::client::answers::PushAnswer, (ErrorCode, serde_json::Value)> {
    let setting = crate::client::answers::PushSetting {
        relay_url: relay.into(),
        handles: handles.iter().map(|h| (*h).to_owned()).collect(),
        push_key,
        replaces,
    };
    app.client
        .put_push(&setting)
        .await
        .map_err(|error| match error {
            crate::error::ClientError::Dispatch { code, current, .. } => (code, current),
            other => panic!("{other:?}"),
        })
}

fn current_key(current: &serde_json::Value) -> Option<[u8; 32]> {
    current["push_key"]
        .as_str()
        .map(|text| pubky_dispatch_core::enc::unb64_array::<32>(text).unwrap())
}

#[tokio::test]
async fn test_push_dispatch_start_and_set_cases_as_the_service() {
    // The scripted Dispatch answers 8.1's cases as the service does (`endpoints_push.rs`).
    let (w, _router, app) = join_with_world_store().await;
    let (code, current) = put_raw(&app, RELAY, &[], None, Some([9; 32]))
        .await
        .unwrap_err();
    assert_eq!((code, current_key(&current)), (ErrorCode::Conflict, None));
    let (code, current) = put_raw(&app, RELAY, &["a"], Some([9; 32]), None)
        .await
        .unwrap_err();
    assert_eq!((code, current_key(&current)), (ErrorCode::Conflict, None));
    let first = put_raw(&app, RELAY, &[], None, None).await.unwrap();
    assert_eq!(first.handles, 0);
    let set = put_raw(&app, RELAY, &["a", "b"], Some(first.push_key), None)
        .await
        .unwrap();
    assert_eq!(set.handles, 2);
    let again = put_raw(&app, RELAY, &[], None, None).await.unwrap();
    assert_eq!((again.push_key, again.handles), (first.push_key, 2));
    for (relay, replaces) in [(OTHER_RELAY, None), (RELAY, Some([9; 32]))] {
        let (code, current) = put_raw(&app, relay, &[], None, replaces).await.unwrap_err();
        assert_eq!(code, ErrorCode::Conflict);
        assert_eq!(current_key(&current), Some(first.push_key));
    }
    for (relay, key) in [(RELAY, [9; 32]), (OTHER_RELAY, first.push_key)] {
        let (code, current) = put_raw(&app, relay, &["x"], Some(key), None)
            .await
            .unwrap_err();
        assert_eq!(code, ErrorCode::Conflict);
        assert_eq!(current_key(&current), Some(first.push_key));
    }
    let rotated = put_raw(&app, OTHER_RELAY, &[], None, Some(first.push_key))
        .await
        .unwrap();
    assert_ne!(rotated.push_key, first.push_key);
    assert_eq!(
        (rotated.relay_url.as_str(), rotated.handles),
        (OTHER_RELAY, 0)
    );
    assert_eq!(w.dispatch.lock().push.len(), 1, "one registration per app");
}

/// A relay URL, handles, `push_key` and `replaces`.
type Case<'a> = (&'a str, &'a [&'a str], Option<[u8; 32]>, Option<[u8; 32]>);

#[tokio::test]
async fn test_push_dispatch_refuses_what_the_service_refuses() {
    // The core's checks: handles on a start, more than 8, `replaces` with `push_key`, and
    // relay URLs that aren't https on 443 without user info or name a private literal.
    let (w, _router, app) = join_with_world_store().await;
    let nine = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let cases: [Case<'_>; 6] = [
        (RELAY, &["a"], None, None),
        (RELAY, &nine, Some([9; 32]), None),
        (RELAY, &[], Some([9; 32]), Some([9; 32])),
        ("http://push.example/hook", &[], None, None),
        ("https://user@push.example/hook", &[], None, None),
        ("https://10.0.0.1/hook", &[], None, None),
    ];
    for (relay, handles, push_key, replaces) in cases {
        let (code, _) = put_raw(&app, relay, handles, push_key, replaces)
            .await
            .unwrap_err();
        assert_eq!(code, ErrorCode::BadRequest, "{relay} {handles:?}");
    }
    assert!(w.dispatch.lock().push.is_empty());
}

#[tokio::test]
async fn test_push_dispatch_drops_the_registration_when_the_app_leaves() {
    // A departure ends the app's currency, and with it its registration (8.1), as at the
    // service; a later call is `403 not_current`.
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    app.register_push(&FakeRelay::default(), RELAY, "device-1")
        .await
        .unwrap();
    assert!(w.dispatch.push_of(&me).is_some());
    w.dispatch.leave(me).unwrap();
    assert!(w.dispatch.push_of(&me).is_none());
    let (code, _) = put_raw(&app, RELAY, &[], None, None).await.unwrap_err();
    assert_eq!(code, ErrorCode::NotCurrent);
}

#[tokio::test]
async fn test_push_handles_past_8_at_one_relay_host_are_refused() {
    // Another app of the account holds 8 handles at the relay's host, spelt otherwise: this
    // app's handle there is refused, as at the service. With 7 there, it is taken.
    for (held, taken) in [(8, false), (7, true)] {
        let (w, _router, mut app) = join_with_world_store().await;
        let me = app.app_id();
        w.dispatch.lock().push.insert(
            [7; 16],
            crate::testing::PushReg {
                relay_url: "https://PUSH.example/other".into(),
                key: ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
                handles: (0..held).map(|i| format!("other-{i}")).collect(),
            },
        );
        let relay = FakeRelay::default();
        let set = app.register_push(&relay, RELAY, "device-1").await;
        let (_, _, handles) = w.dispatch.push_of(&me).unwrap();
        assert_eq!(set.is_ok(), taken, "{held} held: {set:?}");
        assert_eq!(handles.len(), usize::from(taken), "{held} held");
    }
}

// -------------------------------------------------------------------------------------
// HTTP push relay client and push removal (Dispatch spec 9, Dispatch wire 8.1, 8.3)

const RELAY_ORIGIN: &str = "https://push.example";

fn json_response(status: u16, body: &serde_json::Value) -> crate::transport::Response {
    crate::transport::Response {
        status,
        headers: vec![crate::transport::Header::new(
            "content-type",
            "application/json",
        )],
        body: body.to_string().into_bytes(),
    }
}

#[tokio::test]
async fn test_http_push_relay_registers_platforms_and_apns_env() {
    let cases = [
        (
            PushPlatform::Apns {
                env: Some(ApnsEnv::Production),
            },
            "apns",
            Some("production"),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        (
            PushPlatform::Apns {
                env: Some(ApnsEnv::Sandbox),
            },
            "apns",
            Some("sandbox"),
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        ),
        (
            PushPlatform::Apns { env: None },
            "apns",
            None,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (PushPlatform::Fcm, "fcm", None, "fcm-registration-token-123"),
    ];

    for (platform, expected_platform, expected_env, token) in cases {
        let (w, _router, mut app) = join_with_world_store().await;
        let me = app.app_id();
        let mock = Arc::new(crate::transport::MockTransport::new());
        mock.push_response(json_response(
            200,
            &serde_json::json!({ "handle": "dH9r2POzhkcCmW_2TUIRFQ" }),
        ));
        let relay = HttpPushRelay::new(
            RELAY_ORIGIN,
            platform,
            Arc::clone(&mock) as Arc<dyn crate::transport::Transport>,
        )
        .unwrap();

        let reg = app.register_push(&relay, RELAY, token).await.unwrap();
        let (url, key, handles) = w.dispatch.push_of(&me).unwrap();
        assert_eq!(url, RELAY);
        assert_eq!(reg.push_key, key);
        assert_eq!(reg.handles, 1);
        assert_eq!(handles, vec!["dH9r2POzhkcCmW_2TUIRFQ".to_owned()]);

        let requests = mock.requests();
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.origin, RELAY_ORIGIN);
        assert_eq!(req.path_and_query, "/v1/register");
        assert_eq!(req.header("content-type"), Some("application/json"));
        assert_eq!(req.timeout, crate::transport::TimeoutClass::Ordinary);

        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["platform"], expected_platform);
        assert_eq!(body["device_token"], token);
        assert_eq!(body["push_key"], pubky_dispatch_core::enc::b64(&key));
        match expected_env {
            Some(env) => assert_eq!(body["apns_env"], env),
            None => assert!(body.get("apns_env").is_none(), "{body}"),
        }
    }
}

#[tokio::test]
async fn test_http_push_relay_new_device_token_and_rotated_push_key() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let mock = Arc::new(crate::transport::MockTransport::new());
    let relay = HttpPushRelay::new(
        RELAY_ORIGIN,
        PushPlatform::Fcm,
        Arc::clone(&mock) as Arc<dyn crate::transport::Transport>,
    )
    .unwrap();

    // 1. Initial registration.
    mock.push_response(json_response(
        200,
        &serde_json::json!({ "handle": "handle-initial" }),
    ));
    let first = app
        .register_push(&relay, RELAY, "fcm-token-old")
        .await
        .unwrap();
    assert_eq!(
        w.dispatch.push_of(&me).unwrap().2,
        vec!["handle-initial".to_owned()]
    );

    // 2. New device token under the same relay keeps the push key and replaces the handle.
    mock.push_response(json_response(
        200,
        &serde_json::json!({ "handle": "handle-new-token" }),
    ));
    let updated = app
        .register_push(&relay, RELAY, "fcm-token-new")
        .await
        .unwrap();
    assert_eq!(updated.push_key, first.push_key);
    assert_eq!(
        w.dispatch.push_of(&me).unwrap().2,
        vec!["handle-new-token".to_owned()]
    );

    // 3. Rotating the push key registers the saved new device token under the new push key.
    mock.push_response(json_response(
        200,
        &serde_json::json!({ "handle": "handle-rotated" }),
    ));
    let rotated = app.rotate_push_key(&relay).await.unwrap();
    assert_ne!(rotated.push_key, first.push_key);
    assert_eq!(
        w.dispatch.push_of(&me).unwrap().2,
        vec!["handle-rotated".to_owned()]
    );

    let requests = mock.requests();
    assert_eq!(requests.len(), 3);
    let second_body: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
    assert_eq!(second_body["device_token"], "fcm-token-new");
    assert_eq!(
        second_body["push_key"],
        pubky_dispatch_core::enc::b64(&first.push_key)
    );
    let third_body: serde_json::Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(third_body["device_token"], "fcm-token-new");
    assert_eq!(
        third_body["push_key"],
        pubky_dispatch_core::enc::b64(&rotated.push_key)
    );
}

#[tokio::test]
async fn test_http_push_relay_rejects_bad_origin_and_inputs_before_sending() {
    let mock = Arc::new(crate::transport::MockTransport::new());
    let transport = Arc::clone(&mock) as Arc<dyn crate::transport::Transport>;

    for bad_origin in [
        "http://push.example",
        "https://push.example:8443",
        "https://push.example/v1/hook",
        "https://push.example/",
        "https://user@push.example",
        "https://127.0.0.1",
        "https://10.0.0.1",
    ] {
        let err =
            HttpPushRelay::new(bad_origin, PushPlatform::Fcm, Arc::clone(&transport)).unwrap_err();
        assert!(err.is_refusal(), "{bad_origin}: {err:?}");
        assert!(matches!(err, PushRelayError::Refused { status: None, .. }));
    }

    let relay = HttpPushRelay::new(RELAY_ORIGIN, PushPlatform::Fcm, transport).unwrap();
    let key = [7u8; 32];

    // Mismatched relay origin is refused without hitting the transport.
    let err = relay
        .register(OTHER_RELAY.into(), "valid-token".into(), key)
        .await
        .unwrap_err();
    assert!(err.is_refusal());
    assert!(matches!(err, PushRelayError::Refused { status: None, .. }));

    // Invalid device tokens are refused locally without hitting the transport.
    let too_long = "a".repeat(MAX_DEVICE_TOKEN_BYTES + 1);
    for bad_token in ["", "has space", "has\nnewline", "has\x00nul", &too_long] {
        let err = relay
            .register(RELAY.into(), bad_token.into(), key)
            .await
            .unwrap_err();
        assert!(err.is_refusal(), "{err:?}");
        assert!(matches!(err, PushRelayError::Refused { status: None, .. }));
    }
    assert!(mock.requests().is_empty());
}

#[tokio::test]
async fn test_http_push_relay_distinguishes_refusal_from_transient_and_transport_failure() {
    let (_w, _router, mut app) = join_with_world_store().await;
    let mock = Arc::new(crate::transport::MockTransport::new());
    let relay = HttpPushRelay::new(
        RELAY_ORIGIN,
        PushPlatform::Fcm,
        Arc::clone(&mock) as Arc<dyn crate::transport::Transport>,
    )
    .unwrap();

    // Lasting refusals: 400 bad_request, 404 not_found, 413 too_large, 429 quota_exceeded.
    let refusals = [
        (
            400,
            serde_json::json!({ "code": "bad_request", "message": "bad token" }),
        ),
        (
            404,
            serde_json::json!({ "code": "not_found", "message": "not found" }),
        ),
        (
            413,
            serde_json::json!({ "code": "too_large", "message": "too large" }),
        ),
        (
            429,
            serde_json::json!({ "code": "quota_exceeded", "message": "max handles reached" }),
        ),
        (
            403,
            serde_json::json!({ "code": "forbidden", "message": "denied" }),
        ),
    ];
    for (status, body) in refusals {
        mock.push_response(json_response(status, &body));
        let err = app
            .register_push(&relay, RELAY, "fcm-token-1")
            .await
            .unwrap_err();
        match err {
            AppError::PushRelay(relay_err) => {
                assert!(relay_err.is_refusal(), "status {status}: {relay_err:?}");
                assert_eq!(relay_err.retry_after(), None);
                assert!(matches!(
                    relay_err,
                    PushRelayError::Refused {
                        status: Some(s),
                        ..
                    } if s == status
                ));
            }
            other => panic!("status {status}: expected PushRelay error, got {other:?}"),
        }
    }

    // Transient failures: 408, 429 rate_limited (JSON retry_after), 429 (header Retry-After),
    // 500, 502, 503, and malformed/oversized 200 answers.
    let transients = [
        (
            408,
            vec![],
            serde_json::json!({ "code": "request_timeout", "message": "timed out" })
                .to_string()
                .into_bytes(),
            None,
        ),
        (
            429,
            vec![crate::transport::Header::new("retry-after", "12")],
            serde_json::json!({
                "code": "rate_limited",
                "message": "slow down",
                "retry_after": 30
            })
            .to_string()
            .into_bytes(),
            Some(30),
        ),
        (
            429,
            vec![crate::transport::Header::new("retry-after", "45")],
            b"rate limited".to_vec(),
            Some(45),
        ),
        (
            500,
            vec![],
            serde_json::json!({ "code": "internal_error", "message": "db down" })
                .to_string()
                .into_bytes(),
            None,
        ),
        (
            502,
            vec![],
            serde_json::json!({ "code": "upstream_error", "message": "bad gateway" })
                .to_string()
                .into_bytes(),
            None,
        ),
        (
            503,
            vec![crate::transport::Header::new("retry-after", "5")],
            serde_json::json!({ "code": "unavailable", "message": "overloaded" })
                .to_string()
                .into_bytes(),
            Some(5),
        ),
        (200, vec![], b"not json".to_vec(), None),
        (
            200,
            vec![],
            serde_json::json!({ "handle": "" }).to_string().into_bytes(),
            None,
        ),
        (
            200,
            vec![],
            serde_json::json!({ "handle": "h".repeat(MAX_HANDLE_BYTES + 1) })
                .to_string()
                .into_bytes(),
            None,
        ),
        (200, vec![], vec![b'x'; MAX_RELAY_RESPONSE_BYTES + 1], None),
        (302, vec![], Vec::new(), None),
    ];
    for (status, headers, body, expected_retry_after) in transients {
        mock.push_response(crate::transport::Response {
            status,
            headers,
            body,
        });
        let err = app
            .register_push(&relay, RELAY, "fcm-token-1")
            .await
            .unwrap_err();
        match err {
            AppError::PushRelay(relay_err) => {
                assert!(!relay_err.is_refusal(), "status {status}: {relay_err:?}");
                assert_eq!(relay_err.retry_after(), expected_retry_after);
                assert!(matches!(
                    relay_err,
                    PushRelayError::Unavailable {
                        status: Some(s),
                        ..
                    } if s == status
                ));
            }
            other => panic!("status {status}: expected PushRelay error, got {other:?}"),
        }
    }

    // Relay does not answer: timeout and connect failures pass through as transient transport errors.
    for transport_err in [
        TransportError::Timeout,
        TransportError::Connect("connection refused".into()),
    ] {
        mock.push_error(transport_err.clone());
        let err = app
            .register_push(&relay, RELAY, "fcm-token-1")
            .await
            .unwrap_err();
        match err {
            AppError::PushRelay(relay_err) => {
                assert!(!relay_err.is_refusal());
                assert_eq!(relay_err, PushRelayError::Transport(transport_err));
            }
            other => panic!("expected PushRelay::Transport, got {other:?}"),
        }
    }

    // A transport-level origin refusal is a lasting refusal.
    mock.push_error(TransportError::Refused("private address".into()));
    let err = app
        .register_push(&relay, RELAY, "fcm-token-1")
        .await
        .unwrap_err();
    match err {
        AppError::PushRelay(relay_err) => assert!(relay_err.is_refusal()),
        other => panic!("expected PushRelay::Transport(Refused), got {other:?}"),
    }
}

#[tokio::test]
async fn test_http_push_relay_redacts_secrets_from_debug_and_errors() {
    let secret_token = "super-secret-device-token-9876543210";
    let push_key = [0xABu8; 32];
    let push_key_b64 = pubky_dispatch_core::enc::b64(&push_key);
    let push_key_hex = "abababababababab";
    let secret_handle = "secret-handle-do-not-log";
    let raw_sentinel = "raw-body-sentinel-text";

    let mock = Arc::new(crate::transport::MockTransport::new());
    let relay = HttpPushRelay::new(
        RELAY_ORIGIN,
        PushPlatform::Fcm,
        Arc::clone(&mock) as Arc<dyn crate::transport::Transport>,
    )
    .unwrap();

    // Debug of HttpPushRelay leaks neither the origin nor any token/key/handle.
    let relay_debug = format!("{relay:?}");
    for forbidden in [RELAY_ORIGIN, "push.example", secret_token, &push_key_b64] {
        assert!(
            !relay_debug.contains(forbidden),
            "HttpPushRelay Debug leaked {forbidden}: {relay_debug}"
        );
    }

    // Even if a malicious relay echoes the token, push key and handle inside error fields or
    // malformed 200 responses, Display and Debug of PushRelayError must contain none of them.
    let hostile_responses = [
        json_response(
            400,
            &serde_json::json!({
                "code": secret_token,
                "message": format!("{secret_token} {push_key_b64} {push_key_hex} {raw_sentinel}")
            }),
        ),
        json_response(
            429,
            &serde_json::json!({
                "code": "quota_exceeded",
                "message": format!("{secret_token} {push_key_b64} {raw_sentinel}")
            }),
        ),
        json_response(
            503,
            &serde_json::json!({
                "code": "unavailable",
                "message": format!("{secret_token} {push_key_b64} {raw_sentinel}")
            }),
        ),
        crate::transport::Response {
            status: 200,
            headers: Vec::new(),
            body: format!(
                "{{\"handle\":\"{secret_handle}{}\"}}",
                "z".repeat(MAX_HANDLE_BYTES)
            )
            .into_bytes(),
        },
        crate::transport::Response {
            status: 200,
            headers: Vec::new(),
            body: format!("malformed {secret_token} {push_key_b64} {secret_handle} {raw_sentinel}")
                .into_bytes(),
        },
    ];

    for response in hostile_responses {
        mock.push_response(response);
        let err = relay
            .register(RELAY.into(), secret_token.into(), push_key)
            .await
            .unwrap_err();
        let display = err.to_string();
        let debug = format!("{err:?}");
        for text in [&display, &debug] {
            for forbidden in [
                secret_token,
                &push_key_b64,
                push_key_hex,
                secret_handle,
                raw_sentinel,
                RELAY_ORIGIN,
            ] {
                assert!(
                    !text.contains(forbidden),
                    "error leaked {forbidden} in `{text}`"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_push_unregister_clears_handles_and_local_setting() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();

    // Unregistering with nothing registered is a no-op.
    app.unregister_push().await.unwrap();
    assert!(app.take_events().is_empty());

    // Register, then unregister as the last device: Dispatch holds [] under the same push key,
    // and the local setting is deleted.
    let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    app.take_events();
    app.unregister_push().await.unwrap();
    let events = app.take_events();
    assert!(has(&events, |e| matches!(e, AppEvent::PushRemoved)));
    assert!(app.push_registration().await.unwrap().is_none());
    assert!(app.push_handles().await.unwrap().is_none());
    assert!(app.reregister_push(&relay).await.unwrap().is_none());

    let (url, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(url, RELAY);
    assert_eq!(key, first.push_key);
    assert!(handles.is_empty());

    // Registering again later reuses the registration and sets a handle again.
    let again = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    assert_eq!(again.push_key, first.push_key);
    assert_eq!(again.handles, 1);
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
}

#[tokio::test]
async fn test_push_unregister_keeps_other_devices_handles() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();

    let reg = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let own_handle = app.push_handles().await.unwrap().unwrap().handles[0].clone();
    // Other devices' handles (including a duplicate of own_handle to verify filtering).
    app.take_device_push_handles(crate::app::PushHandles {
        push_key: reg.push_key,
        handles: vec!["other-device-1".into(), own_handle, "other-device-2".into()],
    })
    .await
    .unwrap();
    app.take_events();

    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    assert!(app.push_registration().await.unwrap().is_none());
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(key, reg.push_key);
    assert_eq!(
        handles,
        vec!["other-device-1".to_owned(), "other-device-2".to_owned()]
    );
}

#[tokio::test]
async fn test_push_unregister_handles_conflict_failure_and_post_move_setting() {
    let (w, router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();

    // 1. Transient failure keeps the local setting so a retry succeeds.
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "push".into(),
    });
    assert!(matches!(
        app.unregister_push().await.unwrap_err(),
        AppError::Transport(_)
    ));
    assert!(app.push_registration().await.unwrap().is_some());
    app.unregister_push().await.unwrap();
    assert!(app.push_registration().await.unwrap().is_none());

    // 2. If another device rotated the registration (409 conflict), unregister drops the local
    // setting cleanly without disturbing the newer registration.
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    w.dispatch.rotate_push_behind(&me);
    let newer_key = w.dispatch.push_of(&me).unwrap().1;
    app.take_events();
    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    assert!(app.push_registration().await.unwrap().is_none());
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, newer_key);

    // 3. After a provider move, unregister clears the saved setting so reregister_push does
    // nothing.
    app.register_push(&relay, RELAY, "device-1").await.unwrap();
    let n_key = next_key();
    w.dispatch.freeze(&freeze_for(&w, &n_key, 2)).unwrap();
    let next = w.dispatch.import_into(n_key.to_bytes());
    router.add(NEXT, &next);
    app.receive(None).await.unwrap();
    publish_at(
        &w,
        &next,
        Inbox::new(NEXT, n_key.verifying_key().to_bytes()),
        2,
        None,
    );
    app.receive(None).await.unwrap();
    app.unregister_push().await.unwrap();
    assert!(app.reregister_push(&relay).await.unwrap().is_none());
}

#[tokio::test]
async fn test_push_unregister_after_interrupted_reregistration_rotation_or_relay_change() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();

    // 1. Interrupted same-relay re-registration: step-1 answer lost leaves the original handle
    // live at the service and the local record keeps the earlier `push_key`.
    let first = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "push".into(),
    });
    assert!(matches!(
        app.register_push(&relay, RELAY, "device-1-refreshed")
            .await
            .unwrap_err(),
        AppError::Transport(_)
    ));
    // The earlier handle is still live at the service.
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, first.push_key);
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    app.take_events();

    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    assert!(app.push_registration().await.unwrap().is_none());
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(key, first.push_key);
    assert!(
        handles.is_empty(),
        "device handle must be cleared: {handles:?}"
    );

    // 2. Interrupted rotation where step 1 never reached the service (`replacing: Some(old)`):
    let second = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "push".into(),
        after: 0,
    });
    assert!(matches!(
        app.rotate_push_key(&relay).await.unwrap_err(),
        AppError::Transport(_)
    ));
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, second.push_key);
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    app.take_events();

    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(key, second.push_key);
    assert!(
        handles.is_empty(),
        "device handle must be cleared: {handles:?}"
    );

    // 3. Interrupted rotation where step 1 did land (answer lost, new key minted with []):
    let third = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "push".into(),
    });
    assert!(matches!(
        app.rotate_push_key(&relay).await.unwrap_err(),
        AppError::Transport(_)
    ));
    let landed_key = w.dispatch.push_of(&me).unwrap().1;
    assert_ne!(landed_key, third.push_key);
    app.take_events();

    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(key, landed_key);
    assert!(handles.is_empty(), "{handles:?}");

    // 4. Interrupted relay change where step 1 never reached the service (old relay still holds
    // this device's handle under the old key):
    let fourth = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "push".into(),
        after: 0,
    });
    assert!(matches!(
        app.register_push(&relay, OTHER_RELAY, "device-1")
            .await
            .unwrap_err(),
        AppError::Transport(_)
    ));
    assert_eq!(w.dispatch.push_of(&me).unwrap().0, RELAY);
    assert_eq!(w.dispatch.push_of(&me).unwrap().1, fourth.push_key);
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    app.take_events();

    app.unregister_push().await.unwrap();
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    let (_, _, handles) = w.dispatch.push_of(&me).unwrap();
    assert!(
        handles.is_empty(),
        "old relay handle must be cleared: {handles:?}"
    );
}

#[tokio::test]
async fn test_push_unregister_after_bad_request_start_deletes_unregistered_but_keeps_live_key() {
    let (w, _router, mut app) = join_with_world_store().await;
    let me = app.app_id();
    let relay = FakeRelay::default();

    // 1. Fresh registration refused with 400 bad_request (e.g. pushes disabled or unaccepted
    // relay host): no prior key is held, so unregister_push deletes the saved setting locally
    // on 400 without raising PushRemoved.
    w.dispatch.fail_next(Fault::Error {
        path: "push".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    assert!(matches!(
        app.register_push(&relay, RELAY, "device-1")
            .await
            .unwrap_err(),
        AppError::Dispatch(crate::ClientError::Dispatch {
            code: ErrorCode::BadRequest,
            ..
        })
    ));
    assert!(app.push_record().await.unwrap().is_some());
    app.take_events();

    w.dispatch.fail_next(Fault::Error {
        path: "push".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    app.unregister_push().await.unwrap();
    assert!(app.push_record().await.unwrap().is_none());
    assert!(!has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    assert!(app.reregister_push(&relay).await.unwrap().is_none());

    // 2. Same-relay re-registration after an active registration: the earlier push_key is kept
    // in the local record, so a transient 400 (e.g. DNS timeout) during unregister_push keeps
    // the setting for retry instead of abandoning the live handle at the service.
    let active = app.register_push(&relay, RELAY, "device-1").await.unwrap();
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);
    w.dispatch.fail_next(Fault::Error {
        path: "push".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    assert!(matches!(
        app.register_push(&relay, RELAY, "device-1-refreshed")
            .await
            .unwrap_err(),
        AppError::Dispatch(crate::ClientError::Dispatch {
            code: ErrorCode::BadRequest,
            ..
        })
    ));
    assert_eq!(
        app.push_record().await.unwrap().unwrap().push_key,
        Some(active.push_key)
    );
    app.take_events();

    w.dispatch.fail_next(Fault::Error {
        path: "push".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    assert!(matches!(
        app.unregister_push().await.unwrap_err(),
        AppError::Dispatch(crate::ClientError::Dispatch {
            code: ErrorCode::BadRequest,
            ..
        })
    ));
    assert!(app.push_record().await.unwrap().is_some());
    assert_eq!(w.dispatch.push_of(&me).unwrap().2.len(), 1);

    // Retrying unregister_push once the service accepts it clears the live handle.
    app.unregister_push().await.unwrap();
    assert!(app.push_record().await.unwrap().is_none());
    assert!(has(&app.take_events(), |e| matches!(
        e,
        AppEvent::PushRemoved
    )));
    let (_, key, handles) = w.dispatch.push_of(&me).unwrap();
    assert_eq!(key, active.push_key);
    assert!(
        handles.is_empty(),
        "live handle must be cleared: {handles:?}"
    );
}

#[tokio::test]
async fn test_push_old_retry_while_restored_phone_is_registering() {
    use futures_util::FutureExt;
    let w = World::new();
    let mut old = w.join("wallet").await;
    old.receive(None).await.unwrap();
    let backup = old.backup().await.unwrap();
    let relay = FakeRelay::default();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "push".into(),
    });
    assert!(old.register_push(&relay, RELAY, "old").await.is_err());
    let previous = w.dispatch.push_of(&old.app_id()).unwrap().1;
    let mut new = super::pause::restore_elsewhere(&w, &backup).await;
    new.receive(None).await.unwrap();
    let waiting = FakeRelay {
        wait: true,
        ..FakeRelay::default()
    };
    assert!(
        new.register_push(&waiting, RELAY, "new")
            .now_or_never()
            .is_none()
    );
    let active = w.dispatch.push_of(&new.app_id()).unwrap();
    assert_ne!(active.1, previous);
    assert!(active.2.is_empty());
    let retry = old.reregister_push(&relay).await;
    assert!(
        matches!(retry, Err(AppError::Refused(Refusal::Paused))),
        "old phone was not paused"
    );
    assert!(relay.taken.lock().unwrap().is_empty());
    assert_eq!(w.dispatch.push_of(&new.app_id()).unwrap(), active);
}

#[tokio::test]
async fn test_push_waits_for_the_restored_receive_key() {
    let w = World::new();
    let mut old = w.join("wallet").await;
    old.receive(None).await.unwrap();
    let relay = FakeRelay::default();
    old.register_push(&relay, RELAY, "old").await.unwrap();
    let active = w.dispatch.push_of(&old.app_id()).unwrap();
    let backup = old.backup().await.unwrap();
    let mut new = super::pause::restore_elsewhere(&w, &backup).await;
    assert!(new.restore_key_open());
    assert!(matches!(
        new.register_push(&relay, RELAY, "new").await,
        Err(AppError::Refused(Refusal::NotNow(_)))
    ));
    assert_eq!(w.dispatch.push_of(&old.app_id()).unwrap(), active);
    assert_eq!(relay.taken.lock().unwrap().len(), 1);
    new.receive(None).await.unwrap();
    new.register_push(&relay, RELAY, "new").await.unwrap();
    assert_ne!(w.dispatch.push_of(&new.app_id()).unwrap().1, active.1);
}
