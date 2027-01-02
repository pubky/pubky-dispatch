//! Forgetting a processed pair (Dispatch spec 11).
//!
//! The app keeps the (sender, `msg_id`) pair of every message it processed for the
//! retention, so a re-sent copy is dropped as a duplicate (check 9, Dispatch wire 5.1). A
//! protocol that keeps what a message brought, and later gives it up, may want a re-sent copy
//! delivered again instead. Forgetting the pair does that and nothing more: it deletes the
//! pair and its time index, in the commit that carries the protocol's own writes of the same
//! decision, and it makes the app deliver nothing, moves no cursor, and leaves every entry
//! stored locally and every kept effect as they are. A forgotten pair is simply gone, with
//! nothing left for the retention to prune, and no later backup carries it, since a backup
//! carries the pairs the store holds when it is taken.
//!
//! What the caller takes on: from the commit on, a re-sent copy of the message is a new
//! entry, delivered to the protocol again, and the protocol itself must not apply it twice.
//! The message's sender can replay it at will, every copy delivered (Dispatch spec 11).

use pubky_dispatch_core::message::MessagePlaintext;
use serde_json::Value;

use super::feed::FeedState;
use super::protocol::LocalWrite;
use super::protocols::ProtocolSet;
use super::session::CommitWriter;
use super::state::{Processed, key};
use super::{App, AppError, ParkReason, Refusal};

/// A processed pair belongs to the protocol owning its message kind (Dispatch spec 3.3,
/// 11). A kind with no registered owner may be forgotten by any registered protocol.
pub(crate) fn check_owner(
    protocols: &super::ProtocolSet,
    protocol: &str,
    processed: Option<&Processed>,
) -> Result<(), AppError> {
    let Some(processed) = processed else {
        return Ok(());
    };
    pubky_dispatch_core::message::check_kind(&processed.kind)
        .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
    if protocols
        .of_kind(&processed.kind)
        .is_some_and(|owner| owner.name != protocol)
    {
        return Err(Refusal::Usage("the message belongs to another protocol".into()).into());
    }
    Ok(())
}

/// The keys of the pair of `msg_id` from `sender`, if it is held (`processed`, read as the
/// caller sees the store): the pair and its time index.
///
/// # Errors
///
/// [`Refusal::NotNow`] while the message's effect is kept to be sent, or an entry stored
/// locally holds the message, whose pair keeps it from being applied twice (Dispatch spec 8.2,
/// 12.5 "Kept batches"); a store failure or a pair that doesn't read.
pub(crate) fn held_pair(
    feed: &FeedState,
    sender: &[u8; 32],
    msg_id: &str,
    processed: Option<Processed>,
) -> Result<Option<[String; 2]>, AppError> {
    if feed
        .pending_effect()
        .is_some_and(|pending| &pending.sender == sender && pending.msg_id == msg_id)
    {
        return Err(Refusal::NotNow("the message's effect is kept to be sent".into()).into());
    }
    if feed.parked().values().any(|stored| {
        &stored.sender == sender
            && plaintext_msg_id(&stored.plaintext).as_deref() == Some(msg_id)
            && (processed.is_some() || stored.reason == ParkReason::Uncertain)
    }) {
        return Err(Refusal::NotNow("an entry stored locally holds the message".into()).into());
    }
    Ok(processed.map(|processed| {
        [
            key::processed(sender, msg_id),
            key::processed_at(processed.at_ms, sender, msg_id),
        ]
    }))
}

/// What forgetting the pairs under `keys` counts against
/// [`super::MAX_STEP_LOCAL_BYTES`]: each key as a delete of it would
/// ([`super::local_writes_bytes`]).
pub(crate) fn forget_bytes<'a>(keys: impl IntoIterator<Item = &'a String>) -> usize {
    keys.into_iter().fold(0usize, |total, key| {
        total.saturating_add(
            key.len()
                .saturating_add(super::protocol::LOCAL_WRITE_OVERHEAD_BYTES),
        )
    })
}

/// The `msg_id` of a stored entry's signed plaintext, read without requiring `kind` to parse
/// so an uncertain or malformed stored entry still blocks forgetting its pair.
fn plaintext_msg_id(plaintext: &[u8]) -> Option<String> {
    let plaintext = MessagePlaintext::decode(plaintext).ok()?;
    let json: Value = serde_json::from_slice(plaintext.json()).ok()?;
    Some(json.get("msg_id")?.as_str()?.to_owned())
}

/// Delete the processed pair of `(sender, msg_id)` together with `local` writes in one
/// atomic commit through `writer`, returning whether a processed pair was held.
pub(super) async fn commit_forget_processed(
    feed: &FeedState,
    protocols: &ProtocolSet,
    protocol: &str,
    sender: [u8; 32],
    msg_id: &str,
    local: Vec<LocalWrite>,
    writer: &mut CommitWriter<'_>,
) -> Result<bool, AppError> {
    let processed = writer
        .reader()
        .get::<Processed>(&key::processed(&sender, msg_id))
        .await?;
    check_owner(protocols, protocol, processed.as_ref())?;
    let keys = held_pair(feed, &sender, msg_id, processed)?;
    let qualified = super::protocols::qualify(protocol, local);
    let mut tx = writer.tx();
    for key in keys.iter().flatten() {
        tx.delete(key)?;
    }
    tx.local(&qualified)?;
    writer.commit(tx).await?;
    Ok(keys.is_some())
}

impl App {
    /// Forget the processed pair of `msg_id` from `sender`, and commit `local`, the
    /// protocol's own writes that give up what the message brought, in the same commit.
    /// Returns whether a pair was held; forgetting one that isn't, another sender's or an
    /// unknown `msg_id`, changes nothing but `local`. With no pair, ordinary stored inputs
    /// remain and do not prevent these writes; pending or uncertain effects still do.
    ///
    /// Only the registered owner of the message's kind may forget it; another protocol
    /// gets [`Refusal::Usage`] without committing `local`. A kind with no registered owner
    /// may be forgotten by any registered protocol.
    ///
    /// From then on a re-sent copy of the message is delivered as a new entry, and the
    /// protocol must not apply it twice itself: the message's sender can replay it at will,
    /// as often as it likes, and nothing in the app drops a copy as a duplicate any more,
    /// nor shows one with other bytes as a conflict (Dispatch spec 11). Nothing is delivered
    /// again by this call, and
    /// no cursor moves. Inside a receive step, use [`super::ReceiveContext::forget_processed`],
    /// which commits with the step. A caller that commits its own writes apart from this
    /// call forgets first: a crash between the two leaves the protocol still keeping what
    /// it recognises, so a re-sent copy is never applied twice.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`] while the message's effect is kept to be sent, or an entry stored
    /// locally holds its pair or an uncertain effect; [`Refusal::Stopped`] or
    /// [`Refusal::Left`]; a store failure, after
    /// which nothing was written.
    pub async fn forget_processed(
        &mut self,
        protocol: &str,
        sender: [u8; 32],
        msg_id: &str,
        local: &[LocalWrite],
    ) -> Result<bool, AppError> {
        let msg_id = msg_id.to_owned();
        let local = local.to_vec();
        let protocol = protocol.to_owned();
        Box::pin(async move {
            if !self.protocols.contains(&protocol) {
                return Err(
                    Refusal::Usage(format!("no protocol `{protocol}` is registered")).into(),
                );
            }
            self.ready_local().await?;
            self.refuse_when_halted()?;
            let (feed, protocols, mut writer) = self.feed_commit_writer();
            commit_forget_processed(
                feed,
                protocols,
                &protocol,
                sender,
                &msg_id,
                local,
                &mut writer,
            )
            .await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::message::{Message, Sender};
    use pubky_dispatch_core::sig::SignedDoc;
    use serde_json::Map;

    use super::*;
    use crate::app::duty_delivery::EventDelivery;
    use crate::app::events::EPOCH_LEN;
    use crate::app::feed::processed_writes;
    use crate::app::order::FeedEpoch;
    use crate::app::protocol::EntryReceipt;
    use crate::app::session::StoreSession;
    use crate::app::state::{
        DutyEpoch, KeptEntry, PROTOCOL_PREFIX, ParkedEntry, PendingEffect, Tx,
    };
    use crate::error::StoreError;
    use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};
    use crate::testing::{ProtocolSpec, TestProtocol};

    #[tokio::test]
    async fn test_check_owner_held_pair_and_commit_forget_processed_without_app() {
        let ns = "client/forget-detached";
        let tasks = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let chat = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "chat".into(),
            accepts: vec!["chat.msg".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::new(vec![tasks, chat]).unwrap();

        let id = IdentityKey::from_secret([71; 32]);
        let app_keys = AppKeys::from_secrets([72; 32], [73; 32]);
        let sender = id.public();
        let msg_id = "00000000-0000-4000-8000-000000000071";
        let pt = Message {
            kind: "tasks.note".into(),
            msg_id: msg_id.into(),
            created_at_ms: 1_000,
            from: Sender {
                identity: sender,
                app_id: app_keys.app_id_bytes(),
            },
            to: [8; 32],
            refs: Vec::new(),
            body: Map::new(),
        }
        .sign(&app_keys)
        .unwrap();

        // 1. `check_owner` enforces protocol ownership and validates stored kind syntax.
        let owned = Processed {
            kind: "tasks.note".into(),
            hash: pt.hash(),
            at_ms: 2_000,
        };
        check_owner(&protocols, "tasks", Some(&owned)).unwrap();
        assert!(matches!(
            check_owner(&protocols, "chat", Some(&owned)),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));
        let unowned = Processed {
            kind: "other.item".into(),
            hash: pt.hash(),
            at_ms: 2_000,
        };
        check_owner(&protocols, "chat", Some(&unowned)).unwrap();
        let invalid = Processed {
            kind: "BAD KIND".into(),
            hash: pt.hash(),
            at_ms: 2_000,
        };
        assert!(matches!(
            check_owner(&protocols, "tasks", Some(&invalid)),
            Err(AppError::Store(StoreError::Corrupt))
        ));

        // 2. `held_pair` refuses pending effect or parked entries holding the message.
        let mut feed = FeedState::for_join();
        feed.set_pending_effect(PendingEffect {
            body: Vec::new(),
            seq: 1,
            sender,
            msg_id: msg_id.into(),
            hash: pt.hash(),
            accepted_at_ms: 1_000,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: None,
            past_held: false,
            generation: 1,
            stored: None,
            deadlines: Vec::new(),
            kept_ms: 1_000,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [1; 16],
                    invite_code_hash: None,
                    service_key: [2; 32],
                    read_at_ms: 2_000,
                },
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                plaintext: pt.encode(),
            },
        });
        assert!(matches!(
            held_pair(&feed, &sender, msg_id, Some(owned.clone())),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        feed.clear_pending_effect();

        let parked_entry = ParkedEntry {
            receipt: EntryReceipt {
                entry_id: [1; 16],
                invite_code_hash: None,
                service_key: [2; 32],
                read_at_ms: 2_000,
            },
            seq: 1,
            generation: 1,
            sender,
            cert: SignedDoc::from_parts(b"{}", &[0; 64]),
            accepted_at_ms: 1_000,
            plaintext: pt.encode(),
            reason: ParkReason::Refused,
            round: 1,
            released: false,
            keys_at: None,
        };
        feed.insert_parked(1, parked_entry.clone());
        assert!(matches!(
            held_pair(&feed, &sender, msg_id, Some(owned.clone())),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        // Non-uncertain parked entry with no processed pair does not block.
        assert_eq!(held_pair(&feed, &sender, msg_id, None).unwrap(), None);
        // Uncertain parked entry blocks even without a processed pair, including when its
        // stored plaintext lacks a parseable `kind` (which `parked::stored_msg_id` ignores).
        let missing_kind = MessagePlaintext::from_parts(
            app_keys.app_id_bytes(),
            [0; 64],
            format!(r#"{{"msg_id":"{msg_id}"}}"#).into_bytes(),
        )
        .unwrap()
        .encode();
        let bad_kind = MessagePlaintext::from_parts(
            app_keys.app_id_bytes(),
            [0; 64],
            format!(r#"{{"msg_id":"{msg_id}","kind":123}}"#).into_bytes(),
        )
        .unwrap()
        .encode();
        for malformed_plaintext in [missing_kind, bad_kind] {
            let malformed = ParkedEntry {
                plaintext: malformed_plaintext,
                reason: ParkReason::Uncertain,
                ..parked_entry.clone()
            };
            assert_eq!(crate::app::parked::stored_msg_id(&malformed), None);
            feed.insert_parked(1, malformed);
            assert!(matches!(
                held_pair(&feed, &sender, msg_id, None),
                Err(AppError::Refused(Refusal::NotNow(_)))
            ));
        }
        feed.insert_parked(
            1,
            ParkedEntry {
                reason: ParkReason::Uncertain,
                ..parked_entry
            },
        );
        assert!(matches!(
            held_pair(&feed, &sender, msg_id, None),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        feed.remove_parked_and_retry(1);
        assert_eq!(
            held_pair(&feed, &sender, msg_id, Some(owned)).unwrap(),
            Some([
                key::processed(&sender, msg_id),
                key::processed_at(2_000, &sender, msg_id),
            ])
        );

        // 3. `commit_forget_processed` leaves pair + local writes intact on failed save, then
        // deletes both keys and commits local writes atomically on retry.
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let mut seed_tx = Tx::new(ns);
        processed_writes(
            &mut seed_tx,
            &sender,
            msg_id,
            "tasks.note",
            pt.hash(),
            2_000,
        )
        .unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [7; EPOCH_LEN],
        };
        let local = vec![LocalWrite::Put {
            key: b"dropped".to_vec(),
            value: b"yes".to_vec(),
        }];
        let local_key = [
            PROTOCOL_PREFIX,
            crate::app::protocols::qualified_key("tasks", b"dropped").as_slice(),
        ]
        .concat();

        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget_processed(
                &feed,
                &protocols,
                "tasks",
                sender,
                msg_id,
                local.clone(),
                &mut writer,
            )
            .await
            .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert!(
            session
                .reader()
                .exists(&key::processed(&sender, msg_id))
                .await
                .unwrap()
        );
        assert!(
            session
                .reader()
                .get_raw(&local_key)
                .await
                .unwrap()
                .is_none()
        );

        session.clear_reloaded();
        let existed = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget_processed(
                &feed,
                &protocols,
                "tasks",
                sender,
                msg_id,
                local,
                &mut writer,
            )
            .await
            .unwrap()
        };
        assert!(existed);
        assert!(
            !session
                .reader()
                .exists(&key::processed(&sender, msg_id))
                .await
                .unwrap()
        );
        assert!(
            !session
                .reader()
                .exists(&key::processed_at(2_000, &sender, msg_id))
                .await
                .unwrap()
        );
        assert_eq!(
            session
                .reader()
                .get_raw(&local_key)
                .await
                .unwrap()
                .as_deref(),
            Some(b"yes".as_slice())
        );

        // Repeating returns `Ok(false)` once no pair remains.
        let again = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget_processed(
                &feed,
                &protocols,
                "tasks",
                sender,
                msg_id,
                Vec::new(),
                &mut writer,
            )
            .await
            .unwrap()
        };
        assert!(!again);
    }
}
