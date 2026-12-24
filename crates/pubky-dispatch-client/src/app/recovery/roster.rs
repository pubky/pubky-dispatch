//! The identity-signed document at the start of the recovered account (Dispatch spec 12.6).

use std::collections::BTreeSet;

use pubky_dispatch_core::chain::{ItemType, ServiceTransition, Verifier};
use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::ops::Position;
use pubky_dispatch_core::records::{IdentityDoc, VersionOrder};
use pubky_dispatch_core::sig::SignedDoc;

use super::{App, AppError, FeedItem, FeedQuery, LossRecord, keys};
use crate::app::chain::ChainView;
use crate::app::error::Alarm;
use crate::app::state::{Tx, decode, key};
use crate::client::answers::FeedPage;

const PENDING_ROSTER: &str = "pending-roster/";
const POSSIBLE_MEMBERS: &str = "pending-roster/possible-members";
const PENDING_REMOVALS: &str = "pending-roster/removal/";

fn pending_removal_key(version: u64) -> String {
    format!("{PENDING_REMOVALS}{}", key::num(version))
}

/// The two chain items the service commits together to open the generation (Dispatch wire
/// 7.4.2), read from the zero hash even when the ordinary feed already passed the pair: the
/// opening document and the recovery record's service time.
///
/// The document, the identity key's, is checked first: it is of the stub's generation, the
/// loss's or an earlier one, it declares the loss `held` declares, and `held` is it or a
/// successor. The key it names is that generation's one service key (Dispatch wire 3.3,
/// "Service keys"), which verifies the recovery record, so the opening is kept also by an app
/// that holds no key for that generation, such as one that was offline from before the loss
/// across a key change in place. Where the app holds one, `pinned`, the document must name it.
///
/// # Errors
///
/// [`Alarm::Rollback`] when the document names another key than `pinned`: the service
/// chained a document that contradicts the one the app took for that generation.
pub(super) fn opening(
    first: &FeedItem,
    second: &FeedItem,
    held: &IdentityDoc,
    loss: &LossRecord,
    pinned: Option<[u8; 32]>,
) -> Result<Option<(IdentityDoc, u64)>, Alarm> {
    let (FeedItem::Chain(first), FeedItem::Chain(second)) = (first, second) else {
        return Ok(None);
    };
    let Some(generation) = first.stub.open().ok().map(|envelope| envelope.generation) else {
        return Ok(None);
    };
    if generation > loss.generation {
        return Ok(None);
    }
    let mut verifier = Verifier::new(generation);
    for (item, seq, kind) in [
        (first, 1, ItemType::Service),
        (second, 2, ItemType::Identity),
    ] {
        let Ok(envelope) = verifier.push(&item.stub) else {
            return Ok(None);
        };
        let checked = item
            .item
            .doc_bytes()
            .ok()
            .is_some_and(|bytes| Verifier::check_item(&envelope, kind, &bytes).is_ok());
        if envelope.seq != seq
            || item.seq != seq
            || envelope.generation != generation
            || item.item_type != kind
            || !checked
        {
            return Ok(None);
        }
    }
    let Ok(doc) = IdentityDoc::verify(&second.item, &held.identity()) else {
        return Ok(None);
    };
    if doc.generation() != generation
        || doc.body().recovery_from.is_none()
        || doc.body().recovery_from != held.body().recovery_from
        || !(matches!(
            doc.compare(held),
            VersionOrder::Same | VersionOrder::SameBody
        ) || doc.check_successor(held).is_ok())
    {
        return Ok(None);
    }
    let service_key = doc.inbox().service_key;
    if pinned.is_some_and(|pinned| pinned != service_key) {
        return Err(Alarm::Rollback {
            reason: format!(
                "Dispatch wire 3.3: the document that opens generation {generation} names \
                 another service key than the one held for it"
            ),
        });
    }
    let Ok(ServiceTransition::Recovery {
        recovery_from, at, ..
    }) = ServiceTransition::verify(&first.item, &service_key, &held.identity())
    else {
        return Ok(None);
    };
    Ok(
        (recovery_from >= loss.lost_generation && doc.body().recovery_from == Some(recovery_from))
            .then_some((doc, at)),
    )
}

impl App {
    pub(super) async fn keep_recovery_opening(
        &mut self,
        doc: &IdentityDoc,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let key = key::ident_body(&doc.identity(), doc.version());
        let hash = pubky_dispatch_core::enc::b64(&doc.body_hash());
        if self
            .reader()
            .get::<String>(&key)
            .await?
            .is_some_and(|seen| seen != hash)
        {
            return Err(self
                .raise(Alarm::Equivocation {
                    version: doc.version(),
                })
                .await);
        }
        tx.put(&key, &hash)?;
        tx.put(keys::OPENING, doc.signed())?;
        self.index_pending_removals(doc, tx).await?;
        self.keep_roster_removals(doc, &self.state.own_doc, tx)
            .await
    }

    /// Read one signed document at a time. The opening's commit links original members
    /// to the durable copies by version (Dispatch spec 12.6).
    async fn index_pending_removals(
        &self,
        opening: &IdentityDoc,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let reader = self.reader();
        if !reader.exists(POSSIBLE_MEMBERS).await? {
            return Ok(());
        }
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = reader
                .store
                .scan(&reader.ns, PENDING_REMOVALS.as_bytes(), after.as_deref(), 1)
                .await?;
            let Some((key, bytes)) = page.into_iter().next() else {
                break;
            };
            let signed = decode::<SignedDoc>(&bytes)?;
            let removed =
                IdentityDoc::verify(&signed, &opening.identity()).map_err(|_| super::corrupt())?;
            let expected = pending_removal_key(removed.version());
            if key.as_slice() != expected.as_bytes() {
                return Err(super::corrupt());
            }
            if !self.index_roster_removals(opening, &removed, tx).await? {
                tx.delete(&expected)?;
            }
            after = Some(key);
        }
        tx.delete(POSSIBLE_MEMBERS)?;
        Ok(())
    }

    pub(crate) async fn note_roster_removals(
        &self,
        doc: &IdentityDoc,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let Some(from) = doc.body().recovery_from else {
            return Ok(());
        };
        if self.state.own_doc.body().recovery_from != Some(from) {
            tx.delete_prefix(PENDING_ROSTER)?;
        }
        if doc.body().removed.is_empty() {
            return Ok(());
        }
        // A newer loss may already be on the Homeserver before the app follows it.
        if from < self.state.meta.generation {
            if !self
                .read_in::<LossRecord>(keys::LOSS, tx)
                .await?
                .is_some_and(|loss| loss.lost_generation <= from && from < loss.generation)
            {
                return Ok(());
            }
            if let Some(signed) = self.read_in::<SignedDoc>(keys::OPENING, tx).await? {
                let opening =
                    IdentityDoc::verify(&signed, &doc.identity()).map_err(|_| super::corrupt())?;
                return self.keep_roster_removals(&opening, doc, tx).await;
            }
        }
        // A purged App ID never rejoins (Dispatch spec 12.2). Every original member
        // still removable appears in this first document's apps or removed list.
        let mut possible = self
            .read_in::<BTreeSet<[u8; 16]>>(POSSIBLE_MEMBERS, tx)
            .await?
            .unwrap_or_else(|| {
                doc.body()
                    .apps
                    .iter()
                    .map(|app| app.app_id)
                    .chain(doc.body().removed.iter().map(|app| app.app_id))
                    .collect()
            });
        let before = possible.len();
        for removed in &doc.body().removed {
            possible.remove(&removed.app_id);
        }
        if possible.len() < before {
            tx.put(POSSIBLE_MEMBERS, &possible)?;
            tx.put(&pending_removal_key(doc.version()), doc.signed())?;
        }
        Ok(())
    }

    async fn keep_roster_removals(
        &self,
        opening: &IdentityDoc,
        doc: &IdentityDoc,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if self.index_roster_removals(opening, doc, tx).await? {
            tx.put(&format!("loss/removal/{}", doc.version()), doc.signed())?;
        }
        Ok(())
    }

    async fn index_roster_removals(
        &self,
        opening: &IdentityDoc,
        doc: &IdentityDoc,
        tx: &mut Tx,
    ) -> Result<bool, AppError> {
        if opening.body().recovery_from != doc.body().recovery_from
            || opening.check_successor(doc).is_err()
        {
            return Ok(false);
        }
        let mut added = false;
        for removed in &doc.body().removed {
            let id = &removed.app_id;
            if opening.listed_cert(id).is_some() {
                let index = format!("loss/removed/{}", b64(id));
                if self.read_in::<u64>(&index, tx).await?.is_none() {
                    tx.put(&index, &doc.version())?;
                    added = true;
                }
            }
        }
        Ok(added)
    }

    /// The accepted identity-signed successor that explicitly removed an app from the
    /// opening roster (Dispatch spec 4.3, 12.2, 12.6). The app keeps this evidence after the
    /// signer purges the removal. Returns `None` until it has seen the opening and removal.
    ///
    /// # Errors
    ///
    /// As [`Self::recovery_roster`].
    pub async fn recovery_removal(
        &mut self,
        app_id: &[u8; 16],
    ) -> Result<Option<IdentityDoc>, AppError> {
        let Some(opening) = Box::pin(self.recovery_roster()).await? else {
            return Ok(None);
        };
        if opening.listed_cert(app_id).is_none() {
            return Ok(None);
        }
        let reader = self.reader();
        let Some(version) = reader
            .get::<u64>(&format!("loss/removed/{}", b64(app_id)))
            .await?
        else {
            return Ok(None);
        };
        let signed = match reader
            .get::<SignedDoc>(&format!("loss/removal/{version}"))
            .await?
        {
            Some(signed) => signed,
            None => reader
                .get::<SignedDoc>(&pending_removal_key(version))
                .await?
                .ok_or_else(super::corrupt)?,
        };
        let doc =
            IdentityDoc::verify(&signed, &opening.identity()).map_err(|_| super::corrupt())?;
        if doc.version() != version
            || doc.body().recovery_from != opening.body().recovery_from
            || !doc.lists_removed(app_id)
            || opening.check_successor(&doc).is_err()
        {
            return Err(super::corrupt());
        }
        Ok(Some(doc))
    }

    /// The identity-signed document that opened the most recent loss followed by this
    /// app (Dispatch spec 12.6). Its `apps` fix the roster, including an app removed later.
    /// Its `recovery_from` identifies the generation the signer declared lost.
    ///
    /// The verified document survives a reload and a cooperative move. If it has not been
    /// kept, read the first two chain items. A missing loss or unavailable prefix returns
    /// `None`. The document alone gives no evidence of any app's upload.
    ///
    /// # Errors
    ///
    /// A store, service or chain verification error, or a state in which the app has stopped.
    pub async fn recovery_roster(&mut self) -> Result<Option<IdentityDoc>, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        let Some(loss) = self.loss_record().await? else {
            return Ok(None);
        };
        if let Some(signed) = self.reader().get::<SignedDoc>(keys::OPENING).await? {
            let doc = IdentityDoc::verify(&signed, &self.state.meta.identity)
                .map_err(|_| super::corrupt())?;
            if doc.generation() > loss.generation || doc.body().recovery_from.is_none() {
                return Err(super::corrupt());
            }
            return Ok(
                (doc.body().recovery_from == self.state.own_doc.body().recovery_from)
                    .then_some(doc),
            );
        }
        let generation = self.state.meta.generation;
        let Some(mut chain) = self.state.chain.clone() else {
            return Ok(None);
        };
        let page = self
            .recovery_prefix_page(&mut chain, generation, 0, 2)
            .await?;
        let Some(first) = page.items.first() else {
            return Ok(None);
        };
        let next;
        let second = match page.items.get(1) {
            Some(item) => item,
            None if page.more && page.scanned_through == 1 && first.seq() == 1 => {
                next = self
                    .recovery_prefix_page(&mut chain, generation, 1, 1)
                    .await?;
                let Some(item) = next.items.first() else {
                    return Ok(None);
                };
                item
            }
            None => return Ok(None),
        };
        let FeedItem::Chain(opened) = first else {
            return Ok(None);
        };
        let Ok(envelope) = opened.stub.open() else {
            return Ok(None);
        };
        let pinned = self.service_key_of(envelope.generation).await?;
        let doc = match opening(first, second, &self.state.own_doc, &loss, pinned) {
            Ok(Some((doc, _))) => doc,
            Ok(None) => return Ok(None),
            Err(alarm) => return Err(self.raise(alarm).await),
        };
        let mut tx = self.tx()?;
        self.keep_recovery_opening(&doc, &mut tx).await?;
        self.commit(tx).await?;
        Ok(Some(doc))
    }

    pub(super) async fn recovery_prefix_page(
        &mut self,
        chain: &mut ChainView,
        generation: u64,
        seq: u64,
        limit: u32,
    ) -> Result<FeedPage, AppError> {
        let query = FeedQuery {
            after: Some(Position { generation, seq }),
            limit: Some(limit),
            wait: None,
        };
        let result = self.client.feed(query).await;
        let page = self.take(result).await?;
        // A historical lookup must not move the ordinary feed or its checkpoint.
        match chain.feed_page(&page, seq, self.now(), self.state.device.multi_device) {
            Err(AppError::Alarm(alarm)) => return Err(self.raise(alarm).await),
            result => {
                result?;
            }
        }
        Ok(page)
    }
}
