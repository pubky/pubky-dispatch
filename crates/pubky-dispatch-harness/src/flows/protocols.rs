//! Two protocols on one app (Dispatch spec 3.2, Dispatch wire 3.1 "Several protocols"): each
//! message goes to the protocol its kind names, each protocol keeps its own state, and a
//! backup carries one layer per protocol, which a restore puts back apart (Dispatch spec
//! 12.4).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use pubky_dispatch_client::app::{
    App, AppConfig, AppEvent, DeferCustody, OutgoingMessage, ProtocolSet,
};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::{TestIdentity, TestProtocol};
use pubky_dispatch_signer::Signer;
use serde_json::{Value, json};

use super::enrollment::enroll;
use super::join::{app_status, events};
use super::{ORIGIN, STEP_MS};
use crate::parties::{Asking, CHAT, TASKS, sample_protocol};
use crate::{FlowResult, World};

#[cfg(test)]
mod loss_answers;
#[cfg(test)]
mod retained_authority;
#[cfg(test)]
mod zero_listing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitFor {
    MissedCallback,
    Store,
    ProtocolData,
    #[cfg(test)]
    Loss([u8; 32]),
}

struct OrderedProtocol {
    inner: Arc<TestProtocol>,
    held: AtomicBool,
    wait: WaitFor,
    deny_changes: AtomicUsize,
    local_bytes: usize,
}

impl OrderedProtocol {
    fn notice(&self, key: &[u8], value: u8) -> Vec<pubky_dispatch_client::app::LocalWrite> {
        use pubky_dispatch_client::app::{
            LOCAL_WRITE_OVERHEAD_BYTES, LocalWrite, local_writes_bytes,
        };
        if self.local_bytes == 0 {
            return Vec::new();
        }
        let mut writes = vec![LocalWrite::Put {
            key: key.to_vec(),
            value: vec![value],
        }];
        let padding = b"padding".to_vec();
        let bytes = self.local_bytes
            - local_writes_bytes(&writes)
            - 2 * (padding.len() + LOCAL_WRITE_OVERHEAD_BYTES);
        writes.push(LocalWrite::Put {
            key: padding.clone(),
            value: vec![0; bytes],
        });
        writes.push(LocalWrite::Delete { key: padding });
        writes
    }
}

impl pubky_dispatch_client::app::Protocol for OrderedProtocol {
    fn name(&self) -> String {
        self.inner.name()
    }
    fn has_keys(&self, scope: &str) -> bool {
        self.inner.has_keys(scope)
    }
    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.inner.sent_between_own_apps(kind)
    }
    fn check_scopes(
        &self,
        message: &pubky_dispatch_core::message::Message,
        sender: &pubky_dispatch_core::records::AppCert,
        own: &pubky_dispatch_core::records::AppCert,
    ) -> Result<(), String> {
        self.inner.check_scopes(message, sender, own)
    }
    fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
        self.inner.accepts(cert)
    }
    fn check_body(
        &self,
        message: &pubky_dispatch_client::app::ReceivedMessage,
    ) -> Result<(), String> {
        self.inner.check_body(message)
    }
    fn receive(
        &self,
        message: &pubky_dispatch_client::app::ReceivedMessage,
        cx: &mut pubky_dispatch_client::app::ReceiveContext<'_>,
    ) -> pubky_dispatch_client::app::Outcome {
        use pubky_dispatch_client::app::{Effect, LocalWrite, Outcome, StoreFailure};
        if self.held.load(Ordering::Relaxed) {
            match self.wait {
                WaitFor::ProtocolData => {
                    return Outcome::Defer {
                        reason: "list unavailable",
                        custody: DeferCustody::AfterBoundedWait,
                    };
                }
                WaitFor::Store => {
                    return Outcome::Retry(StoreFailure::unavailable(
                        pubky_dispatch_client::error::StoreError::Unavailable,
                    ));
                }
                WaitFor::MissedCallback => {}
                #[cfg(test)]
                WaitFor::Loss(_) => {}
            }
        }
        match cx.sender_disposition(&message.sender) {
            Ok(standing) => Outcome::Apply(Effect {
                ops: Vec::new(),
                local: vec![LocalWrite::Put {
                    key: b"blocked".to_vec(),
                    value: vec![u8::from(standing.blocked)],
                }],
            }),
            Err(error) => Outcome::Drop {
                reason: error.to_string(),
            },
        }
    }
    fn resend_needed(
        &self,
        needed: &pubky_dispatch_client::app::ResendNeeded,
    ) -> Result<Vec<pubky_dispatch_client::app::LocalWrite>, pubky_dispatch_client::app::StoreFailure>
    {
        self.inner.resend_needed(needed)
    }
    fn missed(
        &self,
        missed: &pubky_dispatch_client::app::MissedEntries,
    ) -> Result<Vec<pubky_dispatch_client::app::LocalWrite>, pubky_dispatch_client::app::StoreFailure>
    {
        if self.wait == WaitFor::MissedCallback && self.held.load(Ordering::Relaxed) {
            return Err(pubky_dispatch_client::app::StoreFailure::unavailable(
                pubky_dispatch_client::error::StoreError::Unavailable,
            ));
        }
        self.inner.missed(missed)
    }

    #[cfg(test)]
    fn provider_lost(
        &self,
        loss: &pubky_dispatch_client::app::ProviderLoss,
        view: &pubky_dispatch_client::app::LocalView<'_>,
    ) -> Result<pubky_dispatch_client::app::LossActions, pubky_dispatch_client::app::StoreFailure>
    {
        use pubky_dispatch_client::app::{LocalWrite, LossActions, StoreFailure};
        let WaitFor::Loss(peer) = self.wait else {
            return Ok(LossActions::default());
        };
        if self.held.load(Ordering::Relaxed) {
            return Err(StoreFailure::unavailable(
                pubky_dispatch_client::error::StoreError::Unavailable,
            ));
        }
        assert!(view.local_get(b"resend").unwrap().is_none());
        Ok(LossActions {
            local: vec![LocalWrite::Put {
                key: b"resend".to_vec(),
                value: loss_answers::evidence(loss),
            }],
            reply_peers: vec![peer],
        })
    }

    fn deny_list_changed(
        &self,
        change: &pubky_dispatch_client::app::DenyListChange,
    ) -> Result<Vec<pubky_dispatch_client::app::LocalWrite>, pubky_dispatch_client::app::StoreFailure>
    {
        self.deny_changes.fetch_add(1, Ordering::Relaxed);
        Ok(self.notice(b"deny", u8::from(change.added)))
    }

    fn deny_list_gap(
        &self,
        _: &pubky_dispatch_client::app::DenyListGap,
    ) -> Result<Vec<pubky_dispatch_client::app::LocalWrite>, pubky_dispatch_client::app::StoreFailure>
    {
        Ok(self.notice(b"gap", 1))
    }
}

/// `tasks` and `chat`, in that order.
fn both() -> (Arc<TestProtocol>, Arc<TestProtocol>) {
    (sample_protocol(TASKS), sample_protocol(CHAT))
}

fn set_of(tasks: &Arc<TestProtocol>, chat: &Arc<TestProtocol>) -> Result<ProtocolSet, String> {
    ProtocolSet::new(vec![
        Arc::clone(tasks) as Arc<dyn pubky_dispatch_client::app::Protocol>,
        Arc::clone(chat) as Arc<dyn pubky_dispatch_client::app::Protocol>,
    ])
    .map_err(|error| error.to_string())
}

/// `identity`'s app `name`, approved by `signer` for the scopes of `tasks` and `chat` and
/// joined with both.
async fn joined_with_both(
    world: &World,
    identity: &TestIdentity,
    signer: &mut Signer,
    name: &str,
    protocols: ProtocolSet,
) -> Result<App, Box<dyn std::error::Error>> {
    let asking = Asking::for_scopes(world.app_keys(identity, name)?, &[TASKS, CHAT])?;
    let review = signer.review(asking.request.signed(), &asking.auth)?;
    let approved = signer.approve(review).await?;
    signer.claim_delivered(&approved.request).await?;
    world.advance_ms(STEP_MS);
    let mut app = App::join(
        world.app_env(Arc::new(MemoryStore::new())),
        protocols,
        AppConfig::default(),
        asking.join_request(identity.public(), &approved)?,
    )
    .await?;
    app.receive_and_look_up(None).await?;
    world.outcome("joined", &app_status(&mut app));
    world.advance_ms(STEP_MS);
    Ok(app)
}

/// What each protocol of `app` keeps: the kinds under its own key space, in key order.
async fn kept(app: &App) -> Result<Value, Box<dyn std::error::Error>> {
    let mut of = serde_json::Map::new();
    for name in [TASKS, CHAT] {
        let state = app.protocol_scan(name, b"").await?;
        let kinds: Vec<String> = state
            .into_iter()
            .map(|(_, kind)| String::from_utf8_lossy(&kind).into_owned())
            .collect();
        of.insert(name.to_owned(), json!(kinds));
    }
    Ok(Value::Object(of))
}

/// alice's wallet and bob's shop each run `tasks` and `chat` on one app. alice admits bob,
/// whose shop sends her messages of both protocols, interleaved; the wallet reads them in
/// one read, each handed to the protocol its kind names, which keeps it under its own key
/// space. A layered backup carries one layer per protocol; the wallet restored from it on
/// a new device puts each layer back under its own protocol, and reads on.
///
/// Calls, beyond the join's and the messaging flow's: none of their own; `POST
/// /v1/{id}/inbox` of two protocols' kinds to one app, and `GET /v1/{id}/feed` with them.
///
/// # Errors
///
/// When a step that should succeed against any Dispatch fails.
pub async fn two_protocols(world: &World) -> FlowResult {
    let alice = world.identity("alice")?;
    let bob = world.identity("bob")?;
    world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
    let mut alice_signer = enroll(world, &alice, ORIGIN).await?;
    let mut bob_signer = enroll(world, &bob, ORIGIN).await?;
    let (tasks, chat) = both();
    let mut wallet = joined_with_both(
        world,
        &alice,
        &mut alice_signer,
        "wallet",
        set_of(&tasks, &chat)?,
    )
    .await?;
    let (shop_tasks, shop_chat) = both();
    let mut shop = joined_with_both(
        world,
        &bob,
        &mut bob_signer,
        "shop",
        set_of(&shop_tasks, &shop_chat)?,
    )
    .await?;
    let record = pubky_dispatch_core::records::AppRecord::verify(wallet.record(), &alice.public())?;
    world.outcome("the wallet's record accepts", &json!(record.body().accepts));

    wallet.keep_peer(&bob.public()).await?;
    world.outcome("kept peer saved", &app_status(&mut wallet));
    world.advance_ms(STEP_MS);

    // Interleaved: each protocol's messages between the other's.
    for (n, kind) in [TASKS, CHAT, TASKS, CHAT].iter().enumerate() {
        let mut body = serde_json::Map::new();
        body.insert("n".into(), json!(n));
        let (_, delivery) = shop
            .send(OutgoingMessage::new(
                alice.public(),
                &format!("{kind}.item"),
                body,
            ))
            .await?;
        world.outcome(
            &format!("sent {kind}.item"),
            &json!({ "delivery": format!("{delivery:?}").split(' ').next() }),
        );
        world.advance_ms(STEP_MS);
    }

    let report = wallet.receive_and_look_up(None).await?;
    wallet.flush_cursor().await?;
    let before = kept(&wallet).await?;
    let kinds = |protocol: &TestProtocol| -> Vec<String> {
        protocol
            .received()
            .iter()
            .map(|message| message.message.kind.clone())
            .collect()
    };
    world.outcome(
        "received",
        &json!({
            "events": events(&report.events),
            "stopped": report.stopped,
            "tasks": kinds(&tasks),
            "chat": kinds(&chat),
            "kept": before,
            "app": app_status(&mut wallet),
        }),
    );
    world.advance_ms(STEP_MS);
    // Each message went to its own protocol, which keeps it under its own key space.
    let items = |kind: &str| vec![format!("{kind}.item"); 2];
    if kinds(&tasks) != items(TASKS)
        || kinds(&chat) != items(CHAT)
        || before != json!({ TASKS: items(TASKS), CHAT: items(CHAT) })
    {
        return Err("each protocol takes and keeps its own messages alone".into());
    }

    let backup = wallet.backup_layered().await?;
    let layers: Vec<String> = backup
        .layers()?
        .iter()
        .map(|layer| layer.protocol.clone())
        .collect();
    world.outcome("backed up", &json!({ "layers": layers }));
    world.advance_ms(STEP_MS);
    // The device is lost.
    drop(wallet);

    let (tasks, chat) = both();
    let mut restored = App::restore(
        world.app_env(Arc::new(MemoryStore::new())),
        set_of(&tasks, &chat)?,
        AppConfig::default(),
        &backup,
    )
    .await?;
    let after = kept(&restored).await?;
    world.outcome(
        "restored",
        &json!({
            "kept": after,
            "app": app_status(&mut restored),
        }),
    );
    if after != before {
        return Err("the restore puts each layer back under its own protocol".into());
    }
    world.advance_ms(STEP_MS);

    // A message of each protocol after the restore goes to its own protocol, once.
    for kind in [CHAT, TASKS] {
        shop.send(OutgoingMessage::new(
            alice.public(),
            &format!("{kind}.item"),
            serde_json::Map::new(),
        ))
        .await?;
        world.advance_ms(STEP_MS);
    }
    let report = restored.receive_and_look_up(None).await?;
    world.outcome(
        "the restored wallet read on",
        &json!({
            "events": events(&report.events),
            "stopped": report.stopped,
            "tasks": kinds(&tasks),
            "chat": kinds(&chat),
            "kept": kept(&restored).await?,
        }),
    );
    if kinds(&tasks) != [format!("{TASKS}.item")] || kinds(&chat) != [format!("{CHAT}.item")] {
        return Err("each protocol takes its own message after the restore, once".into());
    }
    Ok(())
}

/// A deny change waits while either protocol still holds an earlier message. Both
/// messages observe the sender's standing before the change (Dispatch spec 8.3).
///
/// # Errors
///
/// When an earlier message sees the later deny, or an ordinary operation fails.
pub async fn protocol_deny_barrier(world: &World) -> FlowResult {
    Box::pin(ordered_deny(world, WaitFor::MissedCallback)).await
}

/// An entry already handed to a protocol may be retried after a later deny change,
/// observing the current deny copy on that retry (Dispatch spec 8.2, 8.3).
///
/// # Errors
///
/// When a retry observes the earlier copy, or an ordinary operation fails.
pub async fn protocol_retry_after_deny(world: &World) -> FlowResult {
    Box::pin(ordered_deny(world, WaitFor::Store)).await
}

async fn ordered_deny(world: &World, wait: WaitFor) -> FlowResult {
    let retry = wait != WaitFor::MissedCallback;
    let alice = world.identity("alice")?;
    let bob = world.identity("bob")?;
    let limits = pubky_dispatch::limits::Limits {
        quota_bytes: if retry { 64 * 1024 * 1024 } else { 8 * 1024 },
        sender_share_percent: 100,
        ..pubky_dispatch::limits::Limits::default()
    };
    world
        .add_dispatch_with(ORIGIN, &[&alice, &bob], limits)
        .await?;
    let mut alice_signer = enroll(world, &alice, ORIGIN).await?;
    let mut bob_signer = enroll(world, &bob, ORIGIN).await?;
    let tasks = Arc::new(OrderedProtocol {
        inner: sample_protocol(TASKS),
        held: AtomicBool::new(true),
        wait,
        deny_changes: AtomicUsize::new(0),
        local_bytes: 0,
    });
    let chat = Arc::new(OrderedProtocol {
        inner: sample_protocol(CHAT),
        held: AtomicBool::new(false),
        wait,
        deny_changes: AtomicUsize::new(0),
        local_bytes: 0,
    });
    let protocols = ProtocolSet::new(vec![tasks.clone(), chat.clone()])?;
    let mut wallet = Box::pin(joined_with_both(
        world,
        &alice,
        &mut alice_signer,
        "wallet",
        protocols,
    ))
    .await?;
    let (manager_tasks, manager_chat) = both();
    let mut manager = Box::pin(joined_with_both(
        world,
        &alice,
        &mut alice_signer,
        "manager",
        set_of(&manager_tasks, &manager_chat)?,
    ))
    .await?;
    let (shop_tasks, shop_chat) = both();
    let mut shop = Box::pin(joined_with_both(
        world,
        &bob,
        &mut bob_signer,
        "shop",
        set_of(&shop_tasks, &shop_chat)?,
    ))
    .await?;
    wallet.keep_peer(&bob.public()).await?;
    // With a fresh copy of bob's document his messages are judged in the feed's order, those
    // before the block without it.
    if let Some(ask) = wallet.recipient_lookup(&bob.public()).await? {
        let _ = wallet.take_recipient(ask.ask().await).await?;
    }
    wallet.receive_and_look_up(None).await?;
    if !retry {
        for _ in 0..8 {
            let mut body = serde_json::Map::new();
            body.insert("text".into(), json!("x".repeat(1000)));
            shop.send(OutgoingMessage::new(
                alice.public(),
                &format!("{CHAT}.item"),
                body,
            ))
            .await?;
            manager.receive_and_look_up(None).await?;
            manager.flush_cursor().await?;
            world.advance_ms(STEP_MS);
        }
        wallet.receive_and_look_up(None).await?;
        if wallet.owed_protocol_calls().await? == 0 {
            return Err("inbox pressure did not leave the missed callback owed".into());
        }
    }
    for name in [TASKS, CHAT] {
        shop.send(OutgoingMessage::new(
            alice.public(),
            &format!("{name}.item"),
            serde_json::Map::new(),
        ))
        .await?;
        world.advance_ms(STEP_MS);
    }
    manager.deny(&bob.public()).await?;
    let report = wallet.receive_and_look_up(None).await?;
    if wait == WaitFor::ProtocolData {
        let seq = report
            .events
            .iter()
            .find_map(|event| match event {
                AppEvent::ProtocolDeferred {
                    seq,
                    protocol,
                    reason: "list unavailable",
                    stored_id: None,
                } if protocol == TASKS => Some(*seq),
                _ => None,
            })
            .ok_or("the host did not see the tasks prerequisite")?;
        for _ in 1..pubky_dispatch_client::app::RETRY_EVENT_READS {
            let report = wallet.receive_and_look_up(None).await?;
            if report.cursor.seq >= seq
                || report.events.iter().any(|event| {
                    matches!(
                        event,
                        AppEvent::StoreFailing { .. } | AppEvent::MessageReceived { .. }
                    )
                })
            {
                return Err("a deferred read passed the input, repeated an effect or reported storage failure".into());
            }
        }
    }
    if chat.deny_changes.load(Ordering::Relaxed) != usize::from(retry) {
        return Err("a deny callback crossed the first-delivery barrier".into());
    }
    if wallet.protocol_get(TASKS, b"blocked").await?.is_some()
        || wallet.protocol_get(CHAT, b"blocked").await? != Some(vec![0])
    {
        return Err("the ready protocol did not take its earlier message".into());
    }
    tasks.held.store(false, Ordering::Relaxed);
    let report = wallet.receive_and_look_up(None).await?;
    if wait == WaitFor::ProtocolData {
        let received: Vec<_> = report
            .events
            .iter()
            .filter_map(|event| match event {
                AppEvent::MessageReceived { kind, .. } => Some(kind.as_str()),
                _ => None,
            })
            .collect();
        if received != ["tasks.item"]
            || wallet
                .receive_and_look_up(None)
                .await?
                .events
                .iter()
                .any(|event| matches!(event, AppEvent::MessageReceived { .. }))
        {
            return Err(
                "the restored prerequisite did not complete only the original tasks message once"
                    .into(),
            );
        }
    }
    if tasks.deny_changes.load(Ordering::Relaxed) != 1
        || chat.deny_changes.load(Ordering::Relaxed) != 1
    {
        return Err("the deny change was not handed once to each protocol".into());
    }
    for name in [TASKS, CHAT] {
        let expected = u8::from(retry && name == TASKS);
        if wallet.protocol_get(name, b"blocked").await? != Some(vec![expected]) {
            return Err("a protocol observed the wrong deny copy".into());
        }
    }
    world.outcome(
        "the protocols observed the deny copy",
        &json!({"tasks_blocked": retry, "chat_blocked": false}),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Backend, run_here};

    async fn collection_policy_owner(world: &World) -> FlowResult {
        use pubky_dispatch_client::app::{AppError, Collection, OpBatch, RecordTarget, Refusal};
        use pubky_dispatch_client::testing::ProtocolSpec;
        use pubky_dispatch_core::ident::Policy;
        let alice = world.identity("alice")?;
        world.add_dispatch(ORIGIN, &[&alice]).await?;
        let mut signer = enroll(world, &alice, ORIGIN).await?;
        let protocols = ProtocolSet::new(
            [TASKS, CHAT]
                .into_iter()
                .map(|name| {
                    Arc::new(TestProtocol::new(ProtocolSpec {
                        name: name.to_owned(),
                        keyed_scopes: vec![name.to_owned()],
                        accepts: vec![format!("{name}.item")],
                        collections: vec![Collection::new(
                            &format!("{name}.list"),
                            Policy::new(name, &[name]),
                        )],
                    })) as Arc<dyn pubky_dispatch_client::app::Protocol>
                })
                .collect(),
        )?;
        let mut wallet = Box::pin(joined_with_both(
            world,
            &alice,
            &mut signer,
            "wallet",
            protocols,
        ))
        .await?;
        let target = RecordTarget::new(
            Collection::new("tasks.list", Policy::new(CHAT, &[CHAT])),
            b"different-policy",
        );
        let (_, write) = wallet.record_op(&target, Some(b"{}"), vec![]).await?;
        match wallet
            .submit_batch(OpBatch::for_protocol(CHAT).op(write))
            .await
        {
            Err(AppError::Refused(Refusal::Usage(_))) => Ok(()),
            other => Err(format!("foreign collection write was not refused: {other:?}").into()),
        }
    }

    #[tokio::test]
    async fn test_protocol_collection_owner_uses_its_id_on_both_dispatches() {
        let scripted = Box::pin(run_here(Backend::Scripted, collection_policy_owner)).await;
        let service = Box::pin(run_here(Backend::Service, collection_policy_owner)).await;
        assert!(
            scripted.is_ok() && service.is_ok(),
            "scripted={scripted:?}; service={service:?}"
        );
    }

    async fn callback_batches(world: &World) -> FlowResult {
        let alice = world.identity("alice")?;
        world.add_dispatch(ORIGIN, &[&alice]).await?;
        let mut signer = enroll(world, &alice, ORIGIN).await?;
        let protocols: Vec<_> = [
            TASKS, CHAT, "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
        ]
        .into_iter()
        .map(|name| {
            Arc::new(OrderedProtocol {
                inner: sample_protocol(name),
                held: AtomicBool::new(false),
                wait: WaitFor::MissedCallback,
                deny_changes: AtomicUsize::new(0),
                local_bytes: pubky_dispatch_client::app::MAX_STEP_LOCAL_BYTES,
            })
        })
        .collect();
        let set = ProtocolSet::new(
            protocols
                .iter()
                .map(|p| p.clone() as Arc<dyn pubky_dispatch_client::app::Protocol>)
                .collect(),
        )?;
        let mut wallet =
            Box::pin(joined_with_both(world, &alice, &mut signer, "wallet", set)).await?;
        let (tasks, chat) = both();
        let mut manager = Box::pin(joined_with_both(
            world,
            &alice,
            &mut signer,
            "manager",
            set_of(&tasks, &chat)?,
        ))
        .await?;
        manager.deny(&[83; 32]).await?;
        wallet.receive(None).await?;
        for protocol in protocols {
            let name = pubky_dispatch_client::app::Protocol::name(protocol.as_ref());
            for key in [b"gap".as_slice(), b"deny".as_slice()] {
                if wallet.protocol_get(&name, key).await? != Some(vec![1]) {
                    return Err("a valid callback did not commit its local writes".into());
                }
            }
            if protocol.deny_changes.load(Ordering::Relaxed) != 1 {
                return Err("a completed callback was handed again".into());
            }
        }
        world.outcome(
            "all valid callbacks completed",
            &json!({"protocols": 9, "local_bytes": pubky_dispatch_client::app::MAX_STEP_LOCAL_BYTES}),
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_protocol_callback_batches_run_on_the_calling_thread_at_both_dispatches() {
        let scripted = Box::pin(run_here(Backend::Scripted, callback_batches))
            .await
            .unwrap()
            .unwrap();
        let Some(service) = Box::pin(run_here(Backend::Service, callback_batches))
            .await
            .unwrap()
        else {
            return;
        };
        let verdict = crate::compare::judge(
            "protocol callback batches",
            crate::compare::differences(&service, &scripted),
            crate::allowed::ALLOWED,
        );
        assert!(verdict.agrees(), "{verdict}");
    }

    async fn gap_replacement(world: &World) -> FlowResult {
        use pubky_dispatch_client::app::AppError;
        use pubky_dispatch_client::error::StoreError;
        use pubky_dispatch_client::store::{Fault, FaultStore};

        let alice = world.identity("alice")?;
        let bob = world.identity("bob")?;
        world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
        let mut alice_signer = enroll(world, &alice, ORIGIN).await?;
        let mut bob_signer = enroll(world, &bob, ORIGIN).await?;
        let tasks = Arc::new(OrderedProtocol {
            inner: sample_protocol(TASKS),
            held: AtomicBool::new(false),
            wait: WaitFor::MissedCallback,
            deny_changes: AtomicUsize::new(0),
            local_bytes: 0,
        });
        let protocols = ProtocolSet::new(vec![tasks.clone(), sample_protocol(CHAT)])?;
        let store = Arc::new(FaultStore::new(Arc::new(MemoryStore::new()), Fault::None));
        let asking = Asking::for_scopes(world.app_keys(&alice, "wallet")?, &[TASKS, CHAT])?;
        let request = alice_signer.review(asking.request.signed(), &asking.auth)?;
        let approved = alice_signer.approve(request).await?;
        alice_signer.claim_delivered(&approved.request).await?;
        world.advance_ms(STEP_MS);
        let mut wallet = Box::pin(App::join(
            world.app_env(store.clone()),
            protocols.clone(),
            AppConfig::default(),
            asking.join_request(alice.public(), &approved)?,
        ))
        .await?;
        let (manager_tasks, manager_chat) = both();
        let mut manager = Box::pin(joined_with_both(
            world,
            &alice,
            &mut alice_signer,
            "manager",
            set_of(&manager_tasks, &manager_chat)?,
        ))
        .await?;
        let (shop_tasks, shop_chat) = both();
        let mut shop = Box::pin(joined_with_both(
            world,
            &bob,
            &mut bob_signer,
            "shop",
            set_of(&shop_tasks, &shop_chat)?,
        ))
        .await?;
        wallet.keep_peer(&bob.public()).await?;
        wallet.receive_and_look_up(None).await?;
        wallet.allow_list().await?;
        // The message precedes the deny in the feed, but the gap reads the newer list.
        shop.send(OutgoingMessage::new(
            alice.public(),
            &format!("{TASKS}.item"),
            serde_json::Map::new(),
        ))
        .await?;
        world.advance_ms(STEP_MS);
        manager.deny(&bob.public()).await?;
        // An app loaded again reads the lists for the gap, whose answer is gone.
        wallet = App::load(
            world.app_env(store.clone()),
            protocols.clone(),
            AppConfig::default(),
            wallet.app_id(),
        )
        .await?;
        store.fail_put_once(b"lc/lists_at");
        if !matches!(
            wallet.receive_and_look_up(None).await,
            Err(AppError::Store(StoreError::Unavailable))
        ) {
            return Err("the replacement did not reach its failed commit".into());
        }
        wallet = App::load(
            world.app_env(store.inner()),
            protocols,
            AppConfig::default(),
            wallet.app_id(),
        )
        .await?;
        wallet.receive_and_look_up(None).await?;
        let blocked = wallet.protocol_get(TASKS, b"blocked").await?;
        if blocked != Some(vec![1]) {
            return Err("a message used the obsolete baseline after gap completion".into());
        }
        world.outcome(
            "the message observed the refreshed baseline",
            &json!({"blocked": true}),
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_protocol_gap_replacement_runs_on_the_calling_thread_at_both_dispatches() {
        let scripted = Box::pin(run_here(Backend::Scripted, gap_replacement))
            .await
            .unwrap()
            .unwrap();
        let Some(service) = Box::pin(run_here(Backend::Service, gap_replacement))
            .await
            .unwrap()
        else {
            return;
        };
        let verdict = crate::compare::judge(
            "protocol gap replacement",
            crate::compare::differences(&service, &scripted),
            crate::allowed::ALLOWED,
        );
        assert!(verdict.agrees(), "{verdict}");
    }

    #[tokio::test]
    async fn test_protocol_deny_flows_run_on_the_calling_thread() {
        for backend in [Backend::Scripted, Backend::Service] {
            Box::pin(run_here(backend, protocol_deny_barrier))
                .await
                .unwrap();
            Box::pin(run_here(backend, protocol_retry_after_deny))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn test_protocol_data_wait_leaves_the_other_protocol_running() {
        async fn flow(world: &World) -> FlowResult {
            Box::pin(ordered_deny(world, WaitFor::ProtocolData)).await
        }
        for backend in [Backend::Scripted, Backend::Service] {
            Box::pin(run_here(backend, flow)).await.unwrap();
        }
    }

    struct AdmissionProtocol {
        inner: Arc<TestProtocol>,
        admitted: AtomicBool,
    }

    impl pubky_dispatch_client::app::Protocol for AdmissionProtocol {
        fn name(&self) -> String {
            self.inner.name()
        }
        fn has_keys(&self, scope: &str) -> bool {
            self.inner.has_keys(scope)
        }
        fn sent_between_own_apps(&self, kind: &str) -> bool {
            self.inner.sent_between_own_apps(kind)
        }
        fn check_scopes(
            &self,
            message: &pubky_dispatch_core::message::Message,
            sender: &pubky_dispatch_core::records::AppCert,
            own: &pubky_dispatch_core::records::AppCert,
        ) -> Result<(), String> {
            self.inner.check_scopes(message, sender, own)
        }
        fn accepts(&self, cert: &pubky_dispatch_core::records::AppCert) -> Vec<String> {
            self.inner.accepts(cert)
        }
        fn check_body(
            &self,
            message: &pubky_dispatch_client::app::ReceivedMessage,
        ) -> Result<(), String> {
            self.inner.check_body(message)
        }
        fn missed(
            &self,
            missed: &pubky_dispatch_client::app::MissedEntries,
        ) -> Result<
            Vec<pubky_dispatch_client::app::LocalWrite>,
            pubky_dispatch_client::app::StoreFailure,
        > {
            self.inner.missed(missed)
        }
        fn resend_needed(
            &self,
            needed: &pubky_dispatch_client::app::ResendNeeded,
        ) -> Result<
            Vec<pubky_dispatch_client::app::LocalWrite>,
            pubky_dispatch_client::app::StoreFailure,
        > {
            self.inner.resend_needed(needed)
        }
        fn receive(
            &self,
            message: &pubky_dispatch_client::app::ReceivedMessage,
            cx: &mut pubky_dispatch_client::app::ReceiveContext<'_>,
        ) -> pubky_dispatch_client::app::Outcome {
            use pubky_dispatch_client::app::{LocalWrite, Outcome};
            cx.local(LocalWrite::Put {
                key: b"completed".to_vec(),
                value: message.message.msg_id.as_bytes().to_vec(),
            })
            .unwrap();
            if self.admitted.load(Ordering::SeqCst) {
                Outcome::Consume
            } else {
                Outcome::AwaitAdmission
            }
        }
    }

    async fn admission_with_two_owners(world: &World) -> FlowResult {
        let alice = world.identity("alice")?;
        let bob = world.identity("bob")?;
        world.add_dispatch(ORIGIN, &[&alice, &bob]).await?;
        let mut alice_signer = Box::pin(enroll(world, &alice, ORIGIN)).await?;
        let mut bob_signer = Box::pin(enroll(world, &bob, ORIGIN)).await?;
        let tasks = Arc::new(AdmissionProtocol {
            inner: sample_protocol(TASKS),
            admitted: AtomicBool::new(false),
        });
        let chat = sample_protocol(CHAT);
        let protocols = ProtocolSet::new(vec![tasks.clone(), chat.clone()])?;
        let mut wallet = Box::pin(joined_with_both(
            world,
            &alice,
            &mut alice_signer,
            "wallet",
            protocols.clone(),
        ))
        .await?;
        let (shop_tasks, shop_chat) = both();
        let mut shop = Box::pin(joined_with_both(
            world,
            &bob,
            &mut bob_signer,
            "shop",
            set_of(&shop_tasks, &shop_chat)?,
        ))
        .await?;
        wallet.keep_peer(&bob.public()).await?;
        let mut ids = Vec::new();
        for owner in [TASKS, CHAT] {
            let (id, delivery) = shop
                .send(OutgoingMessage::new(
                    alice.public(),
                    &format!("{owner}.item"),
                    serde_json::Map::new(),
                ))
                .await?;
            assert!(matches!(
                delivery,
                pubky_dispatch_client::app::Delivery::Accepted { .. }
            ));
            ids.push(id);
            world.advance_ms(STEP_MS);
        }
        wallet.receive_and_look_up(None).await?;
        let stored = wallet.parked_entries().await?;
        assert_eq!(
            stored.len(),
            1,
            "one owner waits while the ready owner completes"
        );
        let original = wallet
            .parked_entry(stored[0].stored_id)
            .await?
            .unwrap()
            .receipt;
        assert_eq!(wallet.protocol_get(TASKS, b"completed").await?, None);
        assert_eq!(chat.received().len(), 1);
        assert_eq!(
            wallet.protocol_get(CHAT, ids[1].as_bytes()).await?,
            Some(b"chat.item".to_vec())
        );
        let backup = wallet.backup_layered().await?;
        let mut restored = Box::pin(App::restore(
            world.app_env(Arc::new(MemoryStore::new())),
            protocols,
            AppConfig::default(),
            &backup,
        ))
        .await?;
        assert_eq!(
            restored
                .parked_entry(stored[0].stored_id)
                .await?
                .unwrap()
                .receipt,
            original
        );
        world.advance_ms(STEP_MS);
        restored.refresh_identity().await?;
        tasks.admitted.store(true, Ordering::SeqCst);
        restored.receive_and_look_up(None).await?;
        assert!(restored.parked_entries().await?.is_empty());
        assert_eq!(
            restored.protocol_get(TASKS, b"completed").await?,
            Some(ids[0].as_bytes().to_vec())
        );
        assert_eq!(restored.protocol_get(CHAT, b"completed").await?, None);
        assert_eq!(
            restored.protocol_get(CHAT, ids[1].as_bytes()).await?,
            Some(b"chat.item".to_vec())
        );
        world.outcome("owner admission and completion", &json!({"stored_before":1,"stored_after":0,"chat_completed":true,"receipt_retained":true}));
        Ok(())
    }

    #[tokio::test]
    async fn test_protocol_admission_and_completion_agree_at_both_dispatches() {
        let scripted = Box::pin(run_here(Backend::Scripted, admission_with_two_owners))
            .await
            .unwrap()
            .unwrap();
        let Some(service) = Box::pin(run_here(Backend::Service, admission_with_two_owners))
            .await
            .unwrap()
        else {
            return;
        };
        let verdict = crate::compare::judge(
            "protocol admission",
            crate::compare::differences(&service, &scripted),
            crate::allowed::ALLOWED,
        );
        assert!(verdict.agrees(), "{verdict}");
    }
}
