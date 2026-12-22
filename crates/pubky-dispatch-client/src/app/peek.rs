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

use pubky_dispatch_core::envelope::parse_header;
use pubky_dispatch_core::message::{Message, MessagePlaintext};
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_core::receive::{
    OpenedEntry, Refusal as CheckRefusal, SenderIdentity, check_opened,
};
use pubky_dispatch_core::records::IdentityDoc;

use super::App;
use super::chain::ChainView;
use super::error::{AppError, Refusal};
use super::identity;
use super::protocol::ReceivedMessage;
use super::protocols::Rules;
use super::state::{Cursor, Processed, key};
use crate::client::answers::{EntryItem, FeedItem, FeedPage, FeedQuery};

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

impl App {
    /// A failed receive may have advanced past entries whose page was never committed.
    pub(super) async fn preview_cursor_and_chain(
        &self,
    ) -> Result<(Cursor, Option<ChainView>), AppError> {
        if self.reload {
            let reader = self.reader();
            let cursor = reader.get(key::CURSOR).await?.ok_or_else(super::missing)?;
            return Ok((cursor, ChainView::load(&reader).await?));
        }
        Ok((self.state.cursor, self.state.chain.clone()))
    }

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
    /// [`Refusal::Left`] for an app that left; [`Refusal::Paused`] for a paused one;
    /// [`Refusal::Gone`] for one that isn't current any more, or whose account is gone; a
    /// failed feed read. Returns [`Refusal::NotNow`] after a failed or interrupted save
    /// until a call such as [`App::receive`] reloads the stored state.
    pub async fn peek(&self) -> Result<PeekReport, AppError> {
        Box::pin(async move {
            self.require_loaded()?;
            if self.state.leave.is_some() {
                return Err(Refusal::Left.into());
            }
            self.refuse_paused()?;
            if self.state.gone.is_some() {
                return Err(Refusal::Gone.into());
            }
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
            let (cursor, chain) = self.preview_cursor_and_chain().await?;
            let Some(mut chain) = chain else {
                return Err(Refusal::NotNow("the app isn't registered".into()).into());
            };
            let client = self.own_read_client()?;
            let now = self.now();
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
                    report.chain_verified && chain.feed_page(&page, now, multi).is_ok();
                self.display_entries(&page, cursor, &mut report).await?;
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

    pub(super) async fn display_entries(
        &self,
        page: &FeedPage,
        cursor: Cursor,
        report: &mut PeekReport,
    ) -> Result<(), AppError> {
        let trusted = report.chain_verified && self.state.alarm.is_none() && page.freeze.is_none();
        for item in &page.items {
            if let FeedItem::Entry(entry) = item
                && entry.seq > cursor.seq
                && let Some(peeked) = self
                    .peek_entry(
                        entry,
                        cursor.generation,
                        trusted,
                        super::protocol::EntryReceipt {
                            entry_id: entry.entry_id,
                            invite_code_hash: entry.invite_code_hash,
                            service_key: page.service_key,
                            read_at_ms: page.server_time_ms,
                        },
                    )
                    .await?
            {
                report.items.push(peeked);
            }
        }
        Ok(())
    }

    /// The checks on one entry; `None` for a message already processed.
    async fn peek_entry(
        &self,
        entry: &EntryItem,
        generation: u64,
        trusted: bool,
        receipt: super::protocol::EntryReceipt,
    ) -> Result<Option<Peeked>, AppError> {
        let generic = Ok(Some(Peeked::Generic { seq: entry.seq }));
        if !trusted {
            return generic;
        }
        let Ok(header) = parse_header(&entry.envelope) else {
            return generic;
        };
        let secret = header.kids().find_map(|kid| {
            self.state
                .receive_keys
                .values()
                .find(|held| held.key.kid == kid)
                .map(|held| held.key.secret())
        });
        let Some(secret) = secret else {
            return generic;
        };
        let identity = self.state.meta.identity;
        let Ok(plaintext) = MessagePlaintext::open(&entry.envelope, &identity, &secret) else {
            return generic;
        };
        let Some(doc) = self.fresh_sender_doc(&entry.sender).await? else {
            return generic;
        };
        let opened = OpenedEntry {
            sender: entry.sender,
            cert: &entry.cert,
            accepted_at_ms: entry.accepted_at,
        };
        let protocols = self.protocols.clone();
        let opaque = protocols.opaque_of_json(plaintext.json());
        let rules = Rules::new(&protocols, &self.state.cert, &opaque);
        let received = match check_opened(
            plaintext,
            &opened,
            &identity,
            SenderIdentity::Held(&doc),
            &rules,
            &|_, _| None,
        ) {
            Ok(received) => received,
            Err(CheckRefusal::Duplicate { .. }) => return Ok(None),
            Err(_) => return generic,
        };
        let processed: Option<Processed> = self
            .reader()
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
        if protocols.check_body(&message).is_err() {
            return generic;
        }
        Ok(Some(Peeked::Show {
            seq: entry.seq,
            sender: entry.sender,
            message: Box::new(message.message),
        }))
    }

    /// The sender's `identity.json` for the peek: the own one, or a held copy at most 10
    /// minutes old of an identity not marked as equivocating. Nothing is fetched.
    async fn fresh_sender_doc(&self, sender: &[u8; 32]) -> Result<Option<IdentityDoc>, AppError> {
        if *sender == self.state.meta.identity {
            return Ok(Some(self.state.own_doc.clone()));
        }
        let reader = self.reader();
        if reader.exists(&key::ident_equivocated(sender)).await? {
            return Ok(None);
        }
        let now = self.now();
        Ok(identity::held_copy(&reader, sender)
            .await?
            .filter(|(_, reads)| reads.is_fresh(now))
            .map(|(doc, _)| doc))
    }
}
