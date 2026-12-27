//! Which certificate the service used to filter a collection (Dispatch wire 3.8, 7.4.9).

use pubky_dispatch_core::chain::{ItemType, SignedHead};
use pubky_dispatch_core::ops::{OpKind, Position, SignedOp};
use pubky_dispatch_core::records::AppRecord;
use serde::{Deserialize, Serialize};

use super::{FeedPosition, ListProgress, position, serde_b64};
use crate::app::renewal::Listed;
use crate::app::{App, AppError};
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
        match &self.state.accepted {
            Some(accepted) if went_on && shown.record.is_unreadable() => {
                let accepted = AppRecord::verify(accepted, &self.state.meta.identity)?;
                Ok(Some(accepted.cert().hash()))
            }
            _ => Ok(None),
        }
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
    ) -> Result<Option<bool>, AppError> {
        let Some(own) = self.unconfirmed_page_reader(None, progress, upload).await? else {
            return Ok(None);
        };
        Box::pin(self.follow_page_reader(own)).await.map(Some)
    }

    /// Acquire only the listed account-signed certificate, even when every
    /// protocol is held before its listing. Its normal ordered feed still owes
    /// all entries, including any messages before the renewal. A restore's first read comes
    /// before any listing: it takes the base a record under that certificate builds on.
    /// Returns whether the app's own record in that directory doesn't verify.
    pub(super) async fn follow_page_reader(&mut self, own: OwnDirectory) -> Result<bool, AppError> {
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
        self.look_for_listed_renewal().await?;
        Ok(record_unread)
    }

    /// Look through one more page of the feed for the certificate the newest own
    /// `identity.json` lists for the app, and take it when it is there. Whether there is
    /// more to look through.
    pub(in crate::app) async fn look_for_listed_renewal(&mut self) -> Result<bool, AppError> {
        let me = self.app_id();
        let Some(cert) = self
            .state
            .own_doc
            .listed_cert(&me)
            .filter(|hash| *hash != self.state.cert.hash())
        else {
            return Ok(false);
        };
        let generation = self.state.meta.generation;
        let service = self.state.meta.service_key;
        let delivered = if self.state.cursor.generation == generation {
            self.state.cursor.seq
        } else {
            0
        };
        let prior = self.reader().get::<RenewalSearch>(READER_RENEWAL).await?;
        let (after, from_start) = prior
            .filter(|search| {
                search.service == service && search.generation == generation && search.cert == cert
            })
            .map_or((delivered, delivered == 0), |search| {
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
        let page = self.take(result).await?;
        if page.service_key != service
            || page.head.generation != generation
            || page.next.generation != generation
            || page.freeze.is_some()
            || page.scanned_through < after
        {
            return Ok(false);
        }
        let mut tx = self.tx()?;
        for member in &page.items {
            let FeedItem::Chain(item) = member else {
                continue;
            };
            if item.item_type != ItemType::Op
                || item.seq <= after
                || item.seq > page.scanned_through
            {
                continue;
            }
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
                if let Some(renewal) = self.renewal_from_feed(signed) {
                    // The account already lists this renewal. Take it at its
                    // feed position before retiring the search, so a failed
                    // adoption can replay the same ordered grant after a restart.
                    self.events.push(crate::app::AppEvent::RenewalSeen);
                    self.take_listed_renewal(renewal, (generation, item.seq))
                        .await?;
                }
                tx.delete(READER_RENEWAL)?;
                self.commit(tx).await?;
                return Ok(false);
            }
        }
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
        };
        if search.after != after || search.from_start != from_start {
            tx.put(READER_RENEWAL, &search)?;
            self.commit(tx).await?;
        }
        Ok(ahead || !from_start)
    }
}
