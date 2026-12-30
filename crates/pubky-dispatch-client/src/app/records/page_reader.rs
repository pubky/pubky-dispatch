//! Which certificate the service used to filter a collection (Dispatch wire 3.8, 7.4.9).

use pubky_dispatch_core::chain::{ChainTip, ItemType, SignedHead};
use pubky_dispatch_core::ops::{OpKind, Position, SignedOp};
use serde::{Deserialize, Serialize};

use super::{FeedPosition, ListProgress, position, serde_b64};
use crate::app::renewal::{Listed, Look};
use crate::app::{App, AppError, CallBudget};
use crate::client::answers::{FeedItem, FeedQuery, OwnDirectory, OwnEntry};

pub(super) const READER_RENEWAL: &str = "record_reader_renewal";

#[derive(PartialEq, Eq)]
pub(in crate::app) struct PageReader {
    service: [u8; 32],
    head: SignedHead,
    cert: [u8; 32],
}

/// A search for the account's signed renewal is independent of delivery to the
/// protocol. The normal feed cursor stays before its outstanding listing. It looks from
/// the cursor on, and at the feed's end once more from the feed's start: an app restored
/// from a backup made after its cursor passed the renewal's `cert.put` finds it only there.
#[derive(Serialize, Deserialize)]
struct RenewalSearch {
    #[serde(with = "serde_b64")]
    service: [u8; 32],
    generation: u64,
    #[serde(with = "serde_b64")]
    cert: [u8; 32],
    after: u64,
    from_start: bool,
    /// The last chain item verified on its pages, which the next page goes on from. A search
    /// kept without it begins again.
    verified: Option<Verified>,
}

/// A [`ChainTip`] as kept.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Verified {
    generation: u64,
    seq: u64,
    #[serde(with = "serde_b64")]
    chain_hash: [u8; 32],
}

impl From<Verified> for ChainTip {
    fn from(kept: Verified) -> Self {
        Self {
            generation: kept.generation,
            seq: kept.seq,
            chain_hash: kept.chain_hash,
        }
    }
}

impl From<ChainTip> for Verified {
    fn from(tip: ChainTip) -> Self {
        Self {
            generation: tip.generation,
            seq: tip.seq,
            chain_hash: tip.chain_hash,
        }
    }
}

impl App {
    /// Check the reader at the returned page's head. With no page to read, a
    /// fresh own directory establishes whether the grant really reads nothing.
    pub(super) async fn unconfirmed_page_reader(
        &mut self,
        page: Option<SignedHead>,
        progress: &ListProgress,
        upload: Option<FeedPosition>,
    ) -> Result<Option<OwnDirectory>, AppError> {
        let service = self.state.meta.service_key;
        let cert = self.state.cert.hash();
        // Opening a returned write can refresh the app's identity. Its new
        // certificate cannot complete a range begun under the earlier one.
        let same_reader =
            progress.cert == cert && progress.generation == self.state.meta.generation;
        if same_reader
            && let Some(head) = page
            && self.record_page_reader.as_ref()
                == Some(&PageReader {
                    service,
                    head,
                    cert,
                })
        {
            return Ok(None);
        }
        let own = self.read_own_directory().await.inspect_err(|_| {
            self.record_page_reader = None;
            self.last_collection_read = None;
        })?;
        let (directory, head) = (&own.directory, own.head);
        let me = self.app_id();
        if same_reader
            && head.generation == self.state.meta.generation
            && directory.identity.generation() == head.generation
            && directory.identity.listed_cert(&me) == Some(cert)
            && self.record_cert(&own.entry)? == Some(cert)
            && match page {
                Some(expected) => expected == head,
                None => self.current_directory_head(head, upload).await?,
            }
        {
            self.record_page_reader = Some(PageReader {
                service,
                head,
                cert,
            });
            return Ok(None);
        }
        self.record_page_reader = None;
        self.last_collection_read = None;
        Ok(Some(own))
    }

    /// The certificate of the app's record at the service: the one its own entry shows, or,
    /// once the app went on over an entry whose record doesn't verify, the one the service
    /// accepted (Dispatch spec 4.2).
    fn record_cert(&self, shown: &OwnEntry) -> Result<Option<[u8; 32]>, AppError> {
        if let Some(record) = shown.record.verified() {
            return Ok(Some(record.cert().hash()));
        }
        let went_on = self.state.unread_entry.is_some_and(|entry| entry.went_on);
        if went_on && shown.record.is_unreadable() {
            return Ok(self
                .state
                .verified_accepted_record()?
                .map(|record| record.cert().hash()));
        }
        Ok(None)
    }

    /// An empty enumeration has no record page to qualify its ending. Its
    /// own directory must cover the known account history and pending upload.
    async fn current_directory_head(
        &mut self,
        head: SignedHead,
        upload: Option<FeedPosition>,
    ) -> Result<bool, AppError> {
        self.current_at(head, None).await?;
        if upload.is_some_and(|at| !self.covers_upload(position(head.generation, head.seq), at)) {
            return Ok(false);
        }
        let mut tx = self.tx()?;
        let Some(chain) = self.state.chain.as_mut() else {
            return Ok(false);
        };
        if chain.newest != Some(head) || chain.verified_seq() > head.seq {
            return Ok(false);
        }
        chain.write(&mut tx)?;
        self.commit(tx).await?;
        Ok(true)
    }

    /// [`App::follow_page_reader`] for a listing that asked for no page. `None` when the
    /// service holds the app's certificate as its reader, so the listing can end.
    pub(super) async fn follow_reader_without_a_page(
        &mut self,
        progress: &ListProgress,
        upload: Option<FeedPosition>,
        budget: Option<&CallBudget>,
    ) -> Result<Option<bool>, AppError> {
        let Some(own) = self.unconfirmed_page_reader(None, progress, upload).await? else {
            return Ok(None);
        };
        Box::pin(self.follow_page_reader(own, budget))
            .await
            .map(Some)
    }

    /// Acquire only the listed account-signed certificate, even when every
    /// protocol is held before its listing. Its normal ordered feed still owes
    /// all entries, including any messages before the renewal. A restore's first read comes
    /// before any listing: it takes the base a record under that certificate builds on.
    /// Returns whether the app's own record in that directory doesn't verify.
    pub(super) async fn follow_page_reader(
        &mut self,
        own: OwnDirectory,
        budget: Option<&CallBudget>,
    ) -> Result<bool, AppError> {
        let record_unread = own.entry.record.is_unreadable();
        if self.restore_read_due() {
            return Ok(record_unread);
        }
        let Listed::Entry(entry) = self.take_directory_cert(own).await? else {
            return Ok(record_unread);
        };
        // The listing waits for this record, so its cause is kept also while nothing else
        // had the base to settle: the read then goes on over the entry
        // ([`App::go_on_from_held_record`]).
        if record_unread {
            self.settle_base(&entry).await?;
        }
        if budget.is_none_or(|budget| self.may_read_page(budget)) {
            self.look_at_next_page().await?;
        }
        Ok(record_unread)
    }

    /// Look at one more page of the feed for the certificate the newest own `identity.json`
    /// lists for the app, and take it when it is there. The page passes the checks of the walk's
    /// ([`App::check_page`]), and nothing else of it is acted on: the walk hands over each item
    /// later, in its order. `None` when there is more to look at.
    pub(in crate::app) async fn look_at_next_page(&mut self) -> Result<Option<Look>, AppError> {
        let me = self.app_id();
        let Some(cert) = self.state.other_listed_cert() else {
            return Ok(Some(Look::NotThere));
        };
        let generation = self.state.meta.generation;
        let service = self.state.meta.service_key;
        let delivered = if self.state.cursor.generation == generation {
            self.state.cursor.seq
        } else {
            0
        };
        let prior = self.reader().get::<RenewalSearch>(READER_RENEWAL).await?;
        let prior = prior.filter(|search| {
            search.service == service
                && search.generation == generation
                && search.cert == cert
                && search.verified.is_some()
        });
        let verified = prior.as_ref().and_then(|search| search.verified);
        let (after, from_start) = prior.map_or((delivered, delivered == 0), |search| {
            let from = if search.from_start { 0 } else { delivered };
            (search.after.max(from), search.from_start)
        });
        let result = self
            .client
            .feed(FeedQuery {
                after: Some(Position {
                    generation,
                    seq: after,
                }),
                limit: Some(self.config.page()),
                wait: None,
            })
            .await;
        // How far the walk's last page reaches stays noted as it is
        // ([`crate::client::own::OwnReads::read_through`]): the walk may still take that page
        // from memory, and takes this one again.
        let page = self.take(result).await?;
        let (checked, verified) = self
            .check_page(&page, after, |chain, multi| {
                chain.look_page(&page, after, verified.map(ChainTip::from), multi)
            })
            .await?;
        let mut tx = self.tx()?;
        if let Some(chain) = self.state.chain.as_mut() {
            chain.write(&mut tx)?;
        }
        if page.service_key != service
            || page.head.generation != generation
            || page.next.generation != generation
            || page.freeze.is_some()
        {
            self.commit(tx).await?;
            return Ok(Some(Look::NotThere));
        }
        let mut found = None;
        for member in &page.items {
            let FeedItem::Chain(item) = member else {
                continue;
            };
            if item.item_type != ItemType::Op || item.seq <= after {
                continue;
            }
            // An item from before the checkpoint of a gap has no more than its own stub.
            let envelope = match checked.envelopes.get(&item.seq) {
                Some(envelope) => *envelope,
                None => match item.stub.open() {
                    Ok(envelope) => envelope,
                    Err(_) => continue,
                },
            };
            self.check_chain_item(item, &envelope).await?;
            let own = self.identity();
            let Ok(op) = SignedOp::verify(&item.item, &own, &own, None) else {
                continue;
            };
            if let OpKind::CertPut {
                target_app_id,
                cert: signed,
            } = &op.body().kind
                && target_app_id == &me
                && signed.doc_hash()? == cert
            {
                found = Some((self.renewal_from_feed(signed), item.seq));
                break;
            }
        }
        let Some((renewal, seq)) = found else {
            let ahead = page.more && page.scanned_through > after;
            let search = RenewalSearch {
                service,
                generation,
                cert,
                after: if ahead || from_start {
                    page.scanned_through
                } else {
                    0
                },
                from_start: from_start || !ahead,
                verified: Some(verified.into()),
            };
            tx.put(READER_RENEWAL, &search)?;
            self.commit(tx).await?;
            return Ok((!ahead && from_start).then_some(Look::NotThere));
        };
        // Before the certificate is taken: that asks the service again, and a commit made after
        // it with this page's service time would take the highest one back (Dispatch spec 10.1).
        // The search stays before the item, so one that isn't finished looks at it again.
        self.commit(tx).await?;
        if let Some(renewal) = renewal {
            self.events.push(crate::app::AppEvent::RenewalSeen);
            self.take_listed_renewal(renewal, (generation, seq)).await?;
        }
        let mut tx = self.tx()?;
        tx.delete(READER_RENEWAL)?;
        self.commit(tx).await?;
        Ok(Some(if self.holds_listed_cert() {
            Look::Taken
        } else {
            Look::NotThere
        }))
    }
}
