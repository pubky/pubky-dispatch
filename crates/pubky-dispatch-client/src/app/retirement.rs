//! Remove one idle registration at an app upgrade (Dispatch spec 3.3, 4.2 and 12.4).

use super::feed::{DENY_GAP, FeedState, OwedGap};
use super::next_body::NextBody;
use super::own_record::RecordExpiry;
use super::protocols::ProtocolSet;
use super::records::{LIST_DUE, ListDue};
use super::state::{JoinStep, key};
use super::{App, AppError, Refusal};

fn busy(name: &str, action: &str) -> AppError {
    Refusal::NotNow(format!("to retire `{name}`, {action}")).into()
}

/// Pure check of feed-owned state blocking retirement of protocol `name`: unseen held feed
/// entries, an in-flight pending effect owned by `name`, or parked entries owned by `name` (or
/// unreadable).
pub(super) fn check_feed_retirement_blockers(
    feed: &FeedState,
    protocols: &ProtocolSet,
    name: &str,
) -> Result<(), AppError> {
    let owned = |kind: &str| protocols.of_kind(kind).is_some_and(|r| r.name == name);
    if feed.held().keys().any(|seq| !feed.seen().contains(seq))
        || feed
            .pending_effect()
            .is_some_and(|effect| owned(&effect.kind))
        || feed.parked().values().any(|entry| {
            super::protocols::kind_of_plaintext(&entry.plaintext).is_none_or(|kind| owned(&kind))
        })
    {
        return Err(busy(
            name,
            "resolve held feed entries and its parked messages",
        ));
    }
    Ok(())
}

impl App {
    /// Retire one idle protocol from this installation. Open the app with its full set
    /// and serialize access to its store. Success records the smaller set and any owed
    /// app-record change together. Load with the remaining protocols and call
    /// [`App::receive`] to finish delivery. Earlier layered backups need the old set.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an unknown name, the final protocol or a certificate
    /// with an unowned root. [`Refusal::NotNow`] names work to finish with the original
    /// registration. A refusal leaves the original roster in the store.
    pub async fn retire_protocol(mut self, name: &str) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.check_registered(name)?;
            self.read_base_after_load().await?;
            let remaining = self.protocols.without(name)?;
            remaining.check_cert(&self.state.cert)?;
            remaining.check_own_certificate(&self.state.cert)?;
            if let Some(cert) = self.kept_renewal() {
                remaining.check_cert(cert)?;
                remaining.check_own_certificate(cert)?;
            }
            let reader = self.reader();
            let mut names: Vec<String> = reader
                .get(key::PROTOCOLS)
                .await?
                .ok_or_else(super::missing)?;
            super::check_protocol_names(&names, &self.protocols)?;
            if matches!(self.state.join, JoinStep::Registering { .. })
                || self.reconcile_mode()
                || self.loss_record().await?.is_some_and(|loss| !loss.done())
                || reader.exists(super::provider::keys::MOVE).await?
            {
                return Err(busy(
                    name,
                    "finish joining, reconciliation or the provider change",
                ));
            }
            self.check_retirement_work(name).await?;

            let edits =
                super::record_members::read_record_members(&reader, &self.protocols).await?;
            if edits.members.contains_key(name) {
                return Err(busy(name, "finish signing its pending record member"));
            }
            if super::record_members::holds_record_edit(&reader, name).await? {
                return Err(busy(name, "clear its held record edit"));
            }
            let mut body = NextBody::held(&self.state.record, &self.state.meta.identity)?;
            edits.apply(&mut body);
            if body.body().protocols.contains_key(name) {
                return Err(busy(name, "remove its published protocol member"));
            }
            let mut expiries = self.record_expiries().await?;
            if expiries
                .get(name)
                .is_some_and(|policy| *policy != RecordExpiry::Never)
            {
                return Err(busy(name, "clear its record expiry"));
            }
            let had_expiry = expiries.remove(name).is_some();
            if self.state.pending_record.is_some() || self.state.publication.owed() {
                return Err(busy(name, "finish publishing the pending app record"));
            }
            let accepts: Vec<_> = body
                .body()
                .accepts
                .iter()
                .filter(|kind| self.protocols.of_kind(kind).is_none_or(|r| r.name != name))
                .cloned()
                .collect();
            let record = if accepts != body.body().accepts
                || self
                    .state
                    .publication
                    .needs_delivery(self.state.pending_record.as_ref(), &self.state.record)
                || !edits.is_empty()
            {
                body.set_accepts(accepts);
                let at = self.next_record_time(body.body().updated_at).await?;
                Some(self.sign_record_at(body, &expiries, at)?)
            } else {
                None
            };
            // A member change owed to it goes with it: nothing is told to a protocol gone.
            let owed =
                super::renewal::read_owed_member_changes(&self.reader(), &self.protocols).await?;
            let mut tx = self.tx()?;
            if let Some(mut owed) = owed {
                owed.names.retain(|owner| owner != name);
                match owed.names.is_empty() {
                    true => tx.delete(key::MEMBER_CHANGES_OWED)?,
                    false => tx.put(key::MEMBER_CHANGES_OWED, &owed)?,
                }
            }
            if let Some(record) = record {
                self.stage_own_record(&record, &mut tx)?;
                tx.delete(key::RECORD_MEMBERS)?;
            }
            if had_expiry {
                tx.put(key::RECORD_EXPIRIES, &expiries)?;
            }
            // These receipts accompany only this owner's completed local writes. A
            // live deletion or settlement still needs its owner and was checked above.
            for receipt in self.state.holds.receipts().filter(|r| r.owner == name) {
                tx.delete(&receipt.store_key())?;
            }
            names.retain(|registered| registered != name);
            tx.put(key::PROTOCOLS, &names)?;
            tx.delete(&format!("{}{name}", super::order::TOLD_PREFIX))?;
            tx.delete(&super::recovery::keys::checkpoint(name))?;
            self.commit(tx).await
        })
        .await
    }

    async fn check_retirement_work(&self, name: &str) -> Result<(), AppError> {
        let prefix = [
            super::state::PROTOCOL_PREFIX,
            &super::protocols::qualified_key(name, b""),
        ]
        .concat();
        let reader = self.reader();
        if !reader.scan_raw_page(&prefix, None, 1).await?.is_empty() {
            return Err(busy(name, "finish and clear its local state"));
        }
        if self
            .kept_duties_owned()
            .await?
            .iter()
            .any(|d| d.owners.iter().any(|n| n == name))
        {
            return Err(busy(name, "handle and acknowledge its outstanding events"));
        }
        if super::feed::owed_calls_in(&self.reader(), &self.protocols)
            .await?
            .iter()
            .any(|(_, call)| call.to.iter().any(|n| n == name))
            || reader
                .get::<ListDue>(LIST_DUE)
                .await?
                .is_some_and(|due| due.at(name).is_some())
            || reader
                .get::<OwedGap>(DENY_GAP)
                .await?
                .is_some_and(|gap| gap.to.iter().any(|n| n == name))
        {
            return Err(busy(
                name,
                "finish its outstanding feed callbacks and listings",
            ));
        }
        check_feed_retirement_blockers(&self.state.feed, &self.protocols, name)?;
        if self.state.holds.has_work_for_owner(name) {
            return Err(busy(name, "finish its record settlements"));
        }
        if super::uploaded::owes_record_reread(&self.records(), name).await? {
            return Err(busy(
                name,
                "let the app finish reading records marked by an upload",
            ));
        }
        if super::batch::read_kept_batches(&self.reader(), &self.state.meta, &self.state.cert)
            .await?
            .iter()
            .any(|(_, b)| b.protocol.as_deref() == Some(name))
            || self.has_retained_messages_for(name).await?
        {
            return Err(busy(
                name,
                "finish its saved batches and deliveries and let sent copies expire",
            ));
        }
        Ok(())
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
    use crate::app::Protocol;
    use crate::app::events::ParkReason;
    use crate::app::protocol::EntryReceipt;
    use crate::app::state::{HeldEntry, KeptEntry, ParkedEntry, PendingEffect};
    use crate::testing::{ProtocolSpec, TestProtocol};

    fn protocols() -> ProtocolSet {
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
        ProtocolSet::new(vec![tasks as Arc<dyn Protocol>, chat]).unwrap()
    }

    fn plaintext_bytes(kind: &str) -> Vec<u8> {
        let id = IdentityKey::from_secret([70; 32]);
        let app = AppKeys::from_secrets([71; 32], [72; 32]);
        Message {
            kind: kind.into(),
            msg_id: "00000000-0000-4000-8000-000000000030".into(),
            created_at_ms: 1_000,
            from: Sender {
                identity: id.public(),
                app_id: app.app_id_bytes(),
            },
            to: [9; 32],
            refs: Vec::new(),
            body: Map::new(),
        }
        .sign(&app)
        .unwrap()
        .encode()
    }

    #[test]
    fn test_check_feed_retirement_blockers_without_app() {
        let protocols = protocols();
        let mut feed = FeedState::for_join();
        check_feed_retirement_blockers(&feed, &protocols, "tasks").unwrap();

        // Unseen held entry blocks retirement; marking it seen unblocks.
        feed.insert_held(
            4,
            HeldEntry {
                since_ms: 1_000,
                receipt: EntryReceipt {
                    entry_id: [4; 16],
                    invite_code_hash: None,
                    service_key: [1; 32],
                    read_at_ms: 1_500,
                },
                accepted_at_ms: 1_000,
                sender: [2; 32],
            },
        );
        assert!(matches!(
            check_feed_retirement_blockers(&feed, &protocols, "tasks"),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        feed.insert_seen(4);
        check_feed_retirement_blockers(&feed, &protocols, "tasks").unwrap();

        // Parked entry owned by chat does not block retiring tasks, but blocks retiring chat.
        feed.insert_parked(
            1,
            ParkedEntry {
                receipt: EntryReceipt {
                    entry_id: [5; 16],
                    invite_code_hash: None,
                    service_key: [1; 32],
                    read_at_ms: 1_500,
                },
                seq: 5,
                generation: 2,
                sender: [2; 32],
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                accepted_at_ms: 1_000,
                plaintext: plaintext_bytes("chat.msg"),
                reason: ParkReason::Quota,
                round: 1,
                released: false,
                keys_at: None,
            },
        );
        check_feed_retirement_blockers(&feed, &protocols, "tasks").unwrap();
        assert!(matches!(
            check_feed_retirement_blockers(&feed, &protocols, "chat"),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));

        // Pending effect owned by tasks blocks retiring tasks, not chat (once chat has no parked).
        feed.remove_parked_and_retry(1);
        feed.set_pending_effect(PendingEffect {
            body: Vec::new(),
            seq: 6,
            sender: [2; 32],
            msg_id: "00000000-0000-4000-8000-000000000031".into(),
            hash: [0; 32],
            accepted_at_ms: 1_000,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: None,
            past_held: false,
            generation: 2,
            stored: None,
            deadlines: Vec::new(),
            kept_ms: 1_000,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [6; 16],
                    invite_code_hash: None,
                    service_key: [1; 32],
                    read_at_ms: 1_500,
                },
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                plaintext: Vec::new(),
            },
        });
        assert!(matches!(
            check_feed_retirement_blockers(&feed, &protocols, "tasks"),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        check_feed_retirement_blockers(&feed, &protocols, "chat").unwrap();
    }
}
