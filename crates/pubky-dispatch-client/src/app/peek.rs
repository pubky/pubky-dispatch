//! A push extension's peek (Dispatch spec 9 step 5).
//!
//! The extension fetches the feed after the cursor and runs the receive checks on each entry
//! without their side effects: the envelope opens with a held receive key; the signature
//! and certificate; the sender app current in a copy of the sender identity's
//! `identity.json` at most 10 minutes old and not marked as equivocating; the kind's
//! scopes; the message not processed already, which it only looks up; the protocol's body
//! check, without the effect (Dispatch wire 5.1 check 10); and the page's chain, checked on a
//! copy of the app's chain view. A message that passes is shown; one already
//! processed shows nothing; anything else shows a generic notification, as does every message
//! while the app is stopped on an alarm, or paused, when the peek is refused.
//!
//! A peek commits nothing. It forwards a verified own recovery observation to the owning
//! app before its next action. It doesn't move the cursor, write
//! records, change the chain view or count towards the receive key's rotation (Dispatch spec
//! 3.6). The app processes the messages when it next reads.

use std::collections::BTreeMap;

use pubky_dispatch_core::envelope::parse_header;
use pubky_dispatch_core::message::{Message, MessagePlaintext};
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_core::receive::{
    OpenedEntry, Refusal as CheckRefusal, SenderIdentity, check_opened,
};
use pubky_dispatch_core::records::{AppCert, IdentityDoc};

use super::App;
use super::chain::ChainView;
use super::error::{AppError, Refusal};
use super::identity;
use super::protocol::{EntryReceipt, ReceivedMessage};
use super::protocols::{ProtocolSet, Rules};
use super::state::{Cursor, HeldKey, Processed, Reader, key};
use crate::client::answers::{EntryItem, FeedItem, FeedPage, FeedQuery};
use crate::clock::Clock;

/// The most feed pages one peek reads ([`PeekReport::more`]).
pub const PEEK_PAGES: usize = 2;

/// What the extension shows for one entry.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub enum Peeked {
    /// The message passed the checks: shown.
    Show {
        /// The entry's `seq`.
        seq: u64,
        /// The sender identity.
        sender: [u8; 32],
        /// The message, checked.
        message: Box<Message>,
    },
    /// A generic notification: the message failed a check, its sender couldn't be checked
    /// from a fresh copy, the chain didn't verify, or the app is stopped on an alarm.
    Generic {
        /// The entry's `seq`.
        seq: u64,
    },
}

impl std::fmt::Debug for Peeked {
    // The message's content is the host's to show; `Debug` names the kind only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Peeked::Show { seq, message, .. } => {
                write!(f, "Show(seq {seq}, kind {})", message.kind)
            }
            Peeked::Generic { seq } => write!(f, "Generic(seq {seq})"),
        }
    }
}

/// What a peek found.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct PeekReport {
    /// One item per entry to notify about, in feed order; a message already processed has
    /// none.
    pub items: Vec<Peeked>,
    /// Whether the pages read verified against a copy of the chain view.
    pub chain_verified: bool,
    /// The peek stopped on its budget, [`PEEK_PAGES`] pages or the call's time
    /// ([`super::AppConfig::call_budget_ms`]), with entries after the last one it checked:
    /// the extension shows one generic notification for them. A peek keeps nothing, so the
    /// next one starts at the cursor again; the app checks them when it next reads.
    pub more: bool,
}

/// Narrow read-only view for inspecting feed entries during a peek or display preview
/// without borrowing `App`.
#[derive(Clone, Copy)]
pub(super) struct PeekView<'a> {
    pub(super) own_identity: [u8; 32],
    pub(super) own_cert: &'a AppCert,
    pub(super) own_doc: &'a IdentityDoc,
    pub(super) receive_keys: &'a BTreeMap<u64, HeldKey>,
    pub(super) protocols: &'a ProtocolSet,
    pub(super) reader: &'a Reader,
    pub(super) has_alarm: bool,
    pub(super) clock: &'a dyn Clock,
}

/// Read the cached `identity.json` a sender is judged by without touching `App`: the own
/// document, or a held copy at most 10 minutes old when the sender is not marked equivocating.
/// Samples `clock` per sender after the store reads so freshness is checked at use.
/// Nothing is fetched.
pub(super) async fn fresh_sender_doc_in(
    reader: &Reader,
    own_identity: &[u8; 32],
    own_doc: &IdentityDoc,
    clock: &dyn Clock,
    sender: &[u8; 32],
) -> Result<Option<IdentityDoc>, AppError> {
    if sender == own_identity {
        return Ok(Some(own_doc.clone()));
    }
    if super::directory::read_has_equivocated(reader, sender).await? {
        return Ok(None);
    }
    let held = identity::held_copy(reader, sender).await?;
    let now_ms = clock.now_ms();
    Ok(held
        .filter(|(_, reads)| reads.is_fresh(now_ms))
        .map(|(doc, _)| doc))
}

/// A failed receive may have advanced past entries whose page was never committed; reload the
/// committed cursor and chain view when `needs_reload` is set.
pub(super) async fn preview_cursor_and_chain(
    needs_reload: bool,
    reader: &Reader,
    cursor: Cursor,
    chain: Option<&ChainView>,
) -> Result<(Cursor, Option<ChainView>), AppError> {
    if needs_reload {
        let cursor = reader.get(key::CURSOR).await?.ok_or_else(super::missing)?;
        return Ok((cursor, ChainView::load(reader).await?));
    }
    Ok((cursor, chain.cloned()))
}

/// Open a feed entry's envelope using held receive keys without touching `App` or the store.
fn open_entry(
    receive_keys: &BTreeMap<u64, HeldKey>,
    own_identity: &[u8; 32],
    entry: &EntryItem,
) -> Option<MessagePlaintext> {
    let header = parse_header(&entry.envelope).ok()?;
    let secret = header.kids().find_map(|kid| {
        receive_keys
            .values()
            .find(|held| held.key.kid == kid)
            .map(|held| held.key.secret())
    })?;
    MessagePlaintext::open(&entry.envelope, own_identity, &secret).ok()
}

/// Run read-only peek checks on an already-opened plaintext using only [`PeekView`];
/// `None` for a message already processed.
async fn verify_peeked_plaintext(
    cx: &PeekView<'_>,
    entry: &EntryItem,
    plaintext: MessagePlaintext,
    generation: u64,
    receipt: EntryReceipt,
    sender_doc: &IdentityDoc,
) -> Result<Option<Peeked>, AppError> {
    let generic = Ok(Some(Peeked::Generic { seq: entry.seq }));
    let opened = OpenedEntry {
        sender: entry.sender,
        cert: &entry.cert,
        accepted_at_ms: entry.accepted_at,
    };
    let opaque = cx.protocols.opaque_of_json(plaintext.json());
    let rules = Rules::new(cx.protocols, cx.own_cert, &opaque);
    let received = match check_opened(
        plaintext,
        &opened,
        &cx.own_identity,
        SenderIdentity::Held(sender_doc),
        &rules,
        &|_, _| None,
    ) {
        Ok(received) => received,
        Err(CheckRefusal::Duplicate { .. }) => return Ok(None),
        Err(_) => return generic,
    };
    let processed: Option<Processed> = cx
        .reader
        .get(&key::processed(&entry.sender, &received.message.msg_id))
        .await?;
    if processed.is_some() {
        return Ok(None);
    }
    let message = ReceivedMessage {
        receipt,
        seq: entry.seq,
        generation,
        sender: entry.sender,
        accepted_at_ms: entry.accepted_at,
        message: received.message,
        plaintext: received.plaintext,
        cert: received.cert,
        standing: received.standing,
        parked: false,
        released: false,
        conflict: None,
    };
    if cx.protocols.check_body(&message).is_err() {
        return generic;
    }
    Ok(Some(Peeked::Show {
        seq: entry.seq,
        sender: entry.sender,
        message: Box::new(message.message),
    }))
}

/// Inspect each entry on `page` past `cursor.seq` without side effects and append notifications
/// to `report`.
pub(super) async fn display_entries(
    cx: &PeekView<'_>,
    page: &FeedPage,
    cursor: Cursor,
    report: &mut PeekReport,
) -> Result<(), AppError> {
    let trusted = report.chain_verified && !cx.has_alarm && page.freeze.is_none();
    for item in &page.items {
        if let FeedItem::Entry(entry) = item
            && entry.seq > cursor.seq
        {
            if !trusted {
                report.items.push(Peeked::Generic { seq: entry.seq });
                continue;
            }
            let Some(plaintext) = open_entry(cx.receive_keys, &cx.own_identity, entry) else {
                report.items.push(Peeked::Generic { seq: entry.seq });
                continue;
            };
            let Some(doc) = fresh_sender_doc_in(
                cx.reader,
                &cx.own_identity,
                cx.own_doc,
                cx.clock,
                &entry.sender,
            )
            .await?
            else {
                report.items.push(Peeked::Generic { seq: entry.seq });
                continue;
            };
            if let Some(peeked) = verify_peeked_plaintext(
                cx,
                entry,
                plaintext,
                cursor.generation,
                EntryReceipt {
                    entry_id: entry.entry_id,
                    invite_code_hash: entry.invite_code_hash,
                    service_key: page.service_key,
                    read_at_ms: page.server_time_ms,
                },
                &doc,
            )
            .await?
            {
                report.items.push(peeked);
            }
        }
    }
    Ok(())
}

impl App {
    /// Peek at the feed for a push (Dispatch spec 9 step 5): the receive checks on each entry
    /// after the cursor, read-only. Only the feed is fetched. For a display process that
    /// can exit independently, use the owner's [`App::begin_display_read`], the transport's
    /// durable receipt and [`App::display_preview`].
    ///
    /// The call is bounded: it reads at most [`PEEK_PAGES`] pages, and no page after the
    /// first past the call's time budget ([`super::AppConfig::call_budget_ms`]); what it
    /// left is [`PeekReport::more`]. Its worst case at the defaults is two feed requests.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] for an app stopped on an alarm (Dispatch spec 10.1);
    /// [`Refusal::Left`] for an app that left; [`Refusal::Paused`] for a paused one;
    /// [`Refusal::Gone`] for one that isn't current any more, or whose account is gone; a
    /// failed feed read. Returns [`Refusal::NotNow`] after a failed or interrupted save
    /// until a call such as [`App::receive`] reloads the stored state.
    pub async fn peek(&self) -> Result<PeekReport, AppError> {
        Box::pin(async move {
            self.require_loaded()?;
            self.refuse_when_stopped()?;
            if self
                .client
                .own_reads
                .as_ref()
                .is_some_and(|reads| reads.first().is_some())
            {
                return Err(Refusal::NotNow(
                    "the foreground must retain the service response".into(),
                )
                .into());
            }
            let reader = self.reader();
            let (cursor, chain) = preview_cursor_and_chain(
                self.needs_reload(),
                &reader,
                self.state.cursor,
                self.state.chain.as_ref(),
            )
            .await?;
            let Some(mut chain) = chain else {
                return Err(Refusal::NotNow("the app isn't registered".into()).into());
            };
            let mut client = self.own_read_client()?;
            client.keep_reads_giving_way(&self.client);
            let multi = self.state.device.multi_device;
            let budget = self.begin_budget();
            let mut report = PeekReport {
                items: Vec::new(),
                chain_verified: true,
                more: false,
            };
            let mut after = cursor.seq;
            for page_n in 0..PEEK_PAGES {
                if page_n > 0 && self.spent(&budget) {
                    report.more = true;
                    break;
                }
                let query = FeedQuery {
                    after: Some(Position {
                        generation: cursor.generation,
                        seq: after,
                    }),
                    limit: Some(self.config.page()),
                    wait: None,
                };
                let page = client.feed(query).await?;
                report.chain_verified =
                    report.chain_verified && chain.feed_page(&page, after, multi).is_ok();
                let cx = PeekView {
                    own_identity: self.state.meta.identity,
                    own_cert: &self.state.cert,
                    own_doc: &self.state.own_doc,
                    receive_keys: &self.state.receive.keys,
                    protocols: &self.protocols,
                    reader: &reader,
                    has_alarm: self.state.commit.alarm.is_some(),
                    clock: self.env.clock.as_ref(),
                };
                display_entries(&cx, &page, cursor, &mut report).await?;
                if !page.more || page.scanned_through <= after {
                    break;
                }
                after = page.scanned_through;
                report.more = page_n + 1 == PEEK_PAGES;
            }
            Ok(report)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pubky_dispatch_core::chain::{ChainTip, SignedHead};
    use pubky_dispatch_core::envelope::Recipient;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey, ReceiveKey};
    use pubky_dispatch_core::message::Sender;
    use pubky_dispatch_core::records::{
        AppCertBody, Freeze, FreezeBody, IdentityBody, IdentityPolicy, Inbox, ListedApp,
    };
    use pubky_dispatch_core::sig::SignedDoc;
    use serde_json::Map;

    use super::*;
    use crate::app::DOC_CACHE_MS;
    use crate::app::feed::processed_writes;
    use crate::app::state::{CachedDoc, SourceReads, Tx};
    use crate::clock::TestClock;
    use crate::error::StoreError;
    use crate::store::{
        AcquireOutcome, CommitOutcome, KeyValue, MemoryStore, StateStore, StoreHandle, StoreOwner,
        WriteBatch,
    };
    use crate::testing::{ProtocolSpec, TestProtocol};

    struct SteppedClock {
        samples: Vec<u64>,
        index: AtomicUsize,
    }

    impl Clock for SteppedClock {
        fn now_ms(&self) -> u64 {
            let idx = self.index.fetch_add(1, Ordering::SeqCst);
            *self
                .samples
                .get(idx)
                .or_else(|| self.samples.last())
                .unwrap_or(&0)
        }
    }

    struct AdvancingOnGetStore {
        inner: Arc<MemoryStore>,
        trigger_key: Vec<u8>,
        clock: Arc<TestClock>,
        advance_ms: u64,
    }

    impl StateStore for AdvancingOnGetStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            let value = self.inner.get(ns, key)?;
            if key == self.trigger_key.as_slice() {
                self.clock.advance_ms(self.advance_ms);
            }
            Ok(value)
        }

        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<KeyValue>, StoreError> {
            self.inner.scan(ns, prefix, after, limit)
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

    #[tokio::test]
    async fn test_preview_cursor_fresh_sender_doc_and_display_entries_without_app() {
        let ns = "client/peek-detached";
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>);
        let reader = Reader::new(ns, store.clone());

        let own_id = IdentityKey::from_secret([91; 32]);
        let own_keys = AppKeys::from_secrets([92; 32], [93; 32]);
        let service_key = IdentityKey::from_secret([94; 32]);
        let sender_id = IdentityKey::from_secret([95; 32]);
        let sender_keys = AppKeys::from_secrets([96; 32], [97; 32]);

        let own_cert = AppCert::issue(
            &own_id,
            AppCertBody::new(
                own_id.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["tasks".into()],
                &[],
                100,
                500_000,
            ),
        )
        .unwrap();
        let sender_cert = AppCert::issue(
            &sender_id,
            AppCertBody::new(
                sender_id.public(),
                sender_keys.signing_public(),
                sender_keys.bundle_public(),
                vec!["tasks".into()],
                &[],
                100,
                500_000,
            ),
        )
        .unwrap();

        let mut own_body = IdentityBody::first(
            own_id.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", service_key.public()),
            IdentityPolicy::default(),
        );
        own_body.apps.push(ListedApp {
            app_id: own_cert.app_id(),
            cert: own_cert.hash(),
        });
        let own_doc = IdentityDoc::sign(&own_id, own_body).unwrap();

        let mut sender_body = IdentityBody::first(
            sender_id.public(),
            [0; 16],
            Inbox::new("https://sender.example", service_key.public()),
            IdentityPolicy::default(),
        );
        sender_body.apps.push(ListedApp {
            app_id: sender_cert.app_id(),
            cert: sender_cert.hash(),
        });
        let sender_doc = IdentityDoc::sign(&sender_id, sender_body).unwrap();

        // 1. `preview_cursor_and_chain` returns in-memory when clean and reloads durable when dirty.
        let durable_cursor = Cursor {
            generation: 1,
            seq: 5,
            ..Cursor::default()
        };
        let dirty_cursor = Cursor {
            generation: 1,
            seq: 99,
            ..Cursor::default()
        };
        let mut durable_chain = ChainView::anchored(1, 5, [5; 32]);
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(key::CURSOR, &durable_cursor).unwrap();
        durable_chain.write(&mut seed_tx).unwrap();
        seed_tx.commit(&store).await.unwrap();

        let (c_clean, chain_clean) = preview_cursor_and_chain(false, &reader, dirty_cursor, None)
            .await
            .unwrap();
        assert_eq!(c_clean.seq, 99);
        assert!(chain_clean.is_none());

        let (c_reloaded, chain_reloaded) =
            preview_cursor_and_chain(true, &reader, dirty_cursor, None)
                .await
                .unwrap();
        assert_eq!(c_reloaded.seq, 5);
        assert_eq!(chain_reloaded.unwrap().verified_seq(), 5);

        // 2. `fresh_sender_doc_in`: own doc always returned; cached peer fresh <10m, stale >=10m,
        // and suppressed when marked equivocating.
        let clock = TestClock::new(100_000);
        assert_eq!(
            fresh_sender_doc_in(
                &reader,
                &own_id.public(),
                &own_doc,
                &clock,
                &own_id.public()
            )
            .await
            .unwrap()
            .map(|d| d.version()),
            Some(own_doc.version())
        );
        let mut cache_tx = Tx::new(ns);
        cache_tx
            .put(
                &key::ident_doc(&sender_id.public()),
                &CachedDoc {
                    doc: sender_doc.signed().clone(),
                    reads: SourceReads::of_homeserver(100_000),
                },
            )
            .unwrap();
        cache_tx.commit(&store).await.unwrap();

        // Fresh (1 minute after read).
        clock.set_ms(160_000);
        assert!(
            fresh_sender_doc_in(
                &reader,
                &own_id.public(),
                &own_doc,
                &clock,
                &sender_id.public()
            )
            .await
            .unwrap()
            .is_some()
        );
        // Stale (>=10 minutes after read).
        clock.set_ms(100_000 + DOC_CACHE_MS);
        assert!(
            fresh_sender_doc_in(
                &reader,
                &own_id.public(),
                &own_doc,
                &clock,
                &sender_id.public()
            )
            .await
            .unwrap()
            .is_none()
        );
        // Equivocating sender is suppressed even while fresh.
        let mut eq_tx = Tx::new(ns);
        eq_tx
            .put(&key::ident_equivocated(&sender_id.public()), &())
            .unwrap();
        eq_tx.commit(&store).await.unwrap();
        clock.set_ms(160_000);
        assert!(
            fresh_sender_doc_in(
                &reader,
                &own_id.public(),
                &own_doc,
                &clock,
                &sender_id.public()
            )
            .await
            .unwrap()
            .is_none()
        );
        // Clear equivocation mark for `display_entries` checks below.
        let mut clear_eq = Tx::new(ns);
        clear_eq
            .delete(&key::ident_equivocated(&sender_id.public()))
            .unwrap();
        clear_eq.commit(&store).await.unwrap();

        // 3. `display_entries`: valid fresh entry shows; frozen/alarm emits Generic; processed
        // entry is omitted.
        let rk = ReceiveKey::generate(1).unwrap();
        let receive_keys = BTreeMap::from([(
            1,
            HeldKey {
                key: rk.clone(),
                record: SignedDoc::from_parts(b"{}", &[0; 64]),
                reg_seq: Some(1),
                reg_time_ms: Some(100),
                registered: true,
                pending: Vec::new(),
            },
        )]);
        let msg_id = "00000000-0000-4000-8000-000000000091";
        let pt = Message {
            kind: "tasks.note".into(),
            msg_id: msg_id.into(),
            created_at_ms: 1_500,
            from: Sender {
                identity: sender_id.public(),
                app_id: sender_keys.app_id_bytes(),
            },
            to: own_id.public(),
            refs: Vec::new(),
            body: Map::new(),
        }
        .sign(&sender_keys)
        .unwrap();
        let envelope = pt
            .seal(&own_id.public(), &[Recipient::new(rk.public)], true)
            .unwrap();
        let entry = EntryItem {
            seq: 6,
            entry_id: [6; 16],
            sender: sender_id.public(),
            cert: sender_cert.signed().clone(),
            accepted_at: 2_000,
            invite_code_hash: None,
            envelope,
        };
        let head = SignedHead::sign(
            &service_key,
            &own_id.public(),
            &ChainTip {
                generation: 1,
                seq: 6,
                chain_hash: [6; 32],
            },
        );
        let page = FeedPage {
            server_time_ms: 2_500,
            service_key: service_key.public(),
            items: vec![FeedItem::Entry(entry.clone())],
            next: Position {
                generation: 1,
                seq: 6,
            },
            scanned_through: 6,
            more: false,
            cursor: 5,
            head,
            checkpoint: None,
            freeze: None,
        };
        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::from(proto);

        let cx = PeekView {
            own_identity: own_id.public(),
            own_cert: &own_cert,
            own_doc: &own_doc,
            receive_keys: &receive_keys,
            protocols: &protocols,
            reader: &reader,
            has_alarm: false,
            clock: &clock,
        };
        let mut report = PeekReport {
            items: Vec::new(),
            chain_verified: true,
            more: false,
        };
        display_entries(&cx, &page, durable_cursor, &mut report)
            .await
            .unwrap();
        assert!(matches!(
            report.items.as_slice(),
            [Peeked::Show { seq: 6, sender, message }]
                if *sender == sender_id.public() && message.msg_id == msg_id
        ));

        // Alarm forces Generic.
        let cx_alarm = PeekView {
            has_alarm: true,
            ..cx
        };
        let mut alarm_report = PeekReport {
            items: Vec::new(),
            chain_verified: true,
            more: false,
        };
        display_entries(&cx_alarm, &page, durable_cursor, &mut alarm_report)
            .await
            .unwrap();
        assert_eq!(alarm_report.items, vec![Peeked::Generic { seq: 6 }]);

        // Freeze forces Generic.
        let freeze = Freeze::sign(
            &own_id,
            FreezeBody {
                identity: own_id.public(),
                inbox: Inbox::new("https://next.example", service_key.public()),
                next_generation: 2,
                issued_at: 3_000,
                nonce: [1; 16],
            },
        )
        .unwrap();
        let frozen_page = FeedPage {
            freeze: Some(freeze),
            ..page.clone()
        };
        let mut frozen_report = PeekReport {
            items: Vec::new(),
            chain_verified: true,
            more: false,
        };
        display_entries(&cx, &frozen_page, durable_cursor, &mut frozen_report)
            .await
            .unwrap();
        assert_eq!(frozen_report.items, vec![Peeked::Generic { seq: 6 }]);

        // Already-processed entry is omitted completely.
        let mut proc_tx = Tx::new(ns);
        processed_writes(
            &mut proc_tx,
            &sender_id.public(),
            msg_id,
            "tasks.note",
            pt.hash(),
            2_000,
        )
        .unwrap();
        proc_tx.commit(&store).await.unwrap();
        let mut dup_report = PeekReport {
            items: Vec::new(),
            chain_verified: true,
            more: false,
        };
        display_entries(&cx, &page, durable_cursor, &mut dup_report)
            .await
            .unwrap();
        assert!(dup_report.items.is_empty());

        // 4. `display_entries` samples `clock` per entry so a cached sender crossing
        // `DOC_CACHE_MS` mid-page shows on entry 1 (599,999 ms old) and degrades to Generic
        // on entry 2 (600,000 ms old).
        let msg_id_1 = "00000000-0000-4000-8000-000000000092";
        let msg_id_2 = "00000000-0000-4000-8000-000000000093";
        let make_entry = |seq: u64, id: &str| {
            let pt = Message {
                kind: "tasks.note".into(),
                msg_id: id.into(),
                created_at_ms: 1_500,
                from: Sender {
                    identity: sender_id.public(),
                    app_id: sender_keys.app_id_bytes(),
                },
                to: own_id.public(),
                refs: Vec::new(),
                body: Map::new(),
            }
            .sign(&sender_keys)
            .unwrap();
            let envelope = pt
                .seal(&own_id.public(), &[Recipient::new(rk.public)], true)
                .unwrap();
            EntryItem {
                seq,
                entry_id: [u8::try_from(seq).unwrap(); 16],
                sender: sender_id.public(),
                cert: sender_cert.signed().clone(),
                accepted_at: 2_000,
                invite_code_hash: None,
                envelope,
            }
        };
        let two_entry_page = FeedPage {
            items: vec![
                FeedItem::Entry(make_entry(7, msg_id_1)),
                FeedItem::Entry(make_entry(8, msg_id_2)),
            ],
            scanned_through: 8,
            ..page.clone()
        };
        let stepped = SteppedClock {
            samples: vec![100_000 + DOC_CACHE_MS - 1, 100_000 + DOC_CACHE_MS],
            index: AtomicUsize::new(0),
        };
        let cx_stepped = PeekView {
            clock: &stepped,
            ..cx
        };
        let mut stepped_report = PeekReport {
            items: Vec::new(),
            chain_verified: true,
            more: false,
        };
        display_entries(
            &cx_stepped,
            &two_entry_page,
            durable_cursor,
            &mut stepped_report,
        )
        .await
        .unwrap();
        assert_eq!(stepped_report.items.len(), 2, "{:?}", stepped_report.items);
        assert!(matches!(
            &stepped_report.items[0],
            Peeked::Show { seq: 7, sender, message }
                if *sender == sender_id.public() && message.msg_id == msg_id_1
        ));
        assert_eq!(stepped_report.items[1], Peeked::Generic { seq: 8 });

        // 5. `fresh_sender_doc_in` samples `clock` strictly after awaiting the equivocation
        // store lookup: advancing past `DOC_CACHE_MS` during `read_has_equivocated` returns None.
        let backing = Arc::new(MemoryStore::new());
        let seed_store = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let mut seed_cached = Tx::new(ns);
        seed_cached
            .put(
                &key::ident_doc(&sender_id.public()),
                &CachedDoc {
                    doc: sender_doc.signed().clone(),
                    reads: SourceReads::of_homeserver(100_000),
                },
            )
            .unwrap();
        seed_cached.commit(&seed_store).await.unwrap();

        let delayed_clock = Arc::new(TestClock::new(100_000 + DOC_CACHE_MS - 1));
        let advancing_store = Arc::new(AdvancingOnGetStore {
            inner: backing,
            trigger_key: key::ident_equivocated(&sender_id.public()).into_bytes(),
            clock: Arc::clone(&delayed_clock),
            advance_ms: 1,
        });
        let advancing_reader = Reader::new(
            ns,
            StoreHandle::inline(advancing_store as Arc<dyn StateStore>),
        );
        assert!(
            fresh_sender_doc_in(
                &advancing_reader,
                &own_id.public(),
                &own_doc,
                delayed_clock.as_ref(),
                &sender_id.public(),
            )
            .await
            .unwrap()
            .is_none()
        );
    }
}
