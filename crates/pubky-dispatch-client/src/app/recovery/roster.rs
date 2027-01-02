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
use crate::app::state::{Reader, Tx, decode, key};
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

/// Stage persisting the verified recovery opening document and linking any pending or
/// current roster removals into `tx`. Returns `Ok(Err(Alarm::Equivocation { .. }))` if the
/// store already records a conflicting identity body hash at the opening's version.
pub(super) async fn stage_recovery_opening(
    reader: &Reader,
    doc: &IdentityDoc,
    own_doc: &IdentityDoc,
    tx: &mut Tx,
) -> Result<Result<(), Alarm>, AppError> {
    let key = key::ident_body(&doc.identity(), doc.version());
    let hash = pubky_dispatch_core::enc::b64(&doc.body_hash());
    if reader
        .get::<String>(&key)
        .await?
        .is_some_and(|seen| seen != hash)
    {
        return Ok(Err(Alarm::Equivocation {
            version: doc.version(),
        }));
    }
    tx.put(&key, &hash)?;
    tx.put(keys::OPENING, doc.signed())?;
    index_pending_removals(reader, doc, tx).await?;
    keep_roster_removals(reader, doc, own_doc, tx).await?;
    Ok(Ok(()))
}

/// Read one signed document at a time. The opening's commit links original members
/// to the durable copies by version (Dispatch spec 12.6).
async fn index_pending_removals(
    reader: &Reader,
    opening: &IdentityDoc,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if !reader.exists(POSSIBLE_MEMBERS).await? {
        return Ok(());
    }
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = reader
            .scan_raw_page(PENDING_REMOVALS.as_bytes(), after.as_deref(), 1)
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
        if !index_roster_removals(reader, opening, &removed, tx).await? {
            tx.delete(&expected)?;
        }
        after = Some(key);
    }
    tx.delete(POSSIBLE_MEMBERS)?;
    Ok(())
}

/// Stage roster-removal evidence carried by `doc` into `tx`, indexing directly when the
/// loss opening is already stored or recording pending removals before it arrives.
pub(super) async fn stage_roster_removals(
    reader: &Reader,
    followed_generation: u64,
    own_doc: &IdentityDoc,
    doc: &IdentityDoc,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let Some(from) = doc.body().recovery_from else {
        return Ok(());
    };
    if own_doc.body().recovery_from != Some(from) {
        tx.delete_prefix(PENDING_ROSTER)?;
    }
    if doc.body().removed.is_empty() {
        return Ok(());
    }
    // A newer loss may already be on the Homeserver before the app follows it.
    if from < followed_generation {
        if !reader
            .get_in_tx::<LossRecord>(keys::LOSS, tx)
            .await?
            .is_some_and(|loss| loss.lost_generation <= from && from < loss.generation)
        {
            return Ok(());
        }
        if let Some(signed) = reader.get_in_tx::<SignedDoc>(keys::OPENING, tx).await? {
            let opening =
                IdentityDoc::verify(&signed, &doc.identity()).map_err(|_| super::corrupt())?;
            return keep_roster_removals(reader, &opening, doc, tx).await;
        }
    }
    // A purged App ID never rejoins (Dispatch spec 12.2). Every original member
    // still removable appears in this first document's apps or removed list.
    let mut possible = reader
        .get_in_tx::<BTreeSet<[u8; 16]>>(POSSIBLE_MEMBERS, tx)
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
    reader: &Reader,
    opening: &IdentityDoc,
    doc: &IdentityDoc,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if index_roster_removals(reader, opening, doc, tx).await? {
        tx.put(&format!("loss/removal/{}", doc.version()), doc.signed())?;
    }
    Ok(())
}

async fn index_roster_removals(
    reader: &Reader,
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
            if reader.get_in_tx::<u64>(&index, tx).await?.is_none() {
                tx.put(&index, &doc.version())?;
                added = true;
            }
        }
    }
    Ok(added)
}

/// Read and verify the stored successor document that removed `app_id` from `opening`.
async fn read_recovery_removal(
    reader: &Reader,
    opening: &IdentityDoc,
    app_id: &[u8; 16],
) -> Result<Option<IdentityDoc>, AppError> {
    if opening.listed_cert(app_id).is_none() {
        return Ok(None);
    }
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
    let doc = IdentityDoc::verify(&signed, &opening.identity()).map_err(|_| super::corrupt())?;
    if doc.version() != version
        || doc.body().recovery_from != opening.body().recovery_from
        || !doc.lists_removed(app_id)
        || opening.check_successor(&doc).is_err()
    {
        return Err(super::corrupt());
    }
    Ok(Some(doc))
}

impl App {
    pub(crate) async fn note_roster_removals(
        &self,
        doc: &IdentityDoc,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        stage_roster_removals(
            &self.reader(),
            self.state.meta.generation,
            &self.state.own_doc,
            doc,
            tx,
        )
        .await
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
        read_recovery_removal(&self.reader(), &opening, app_id).await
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
        if let Err(alarm) =
            stage_recovery_opening(&self.reader(), &doc, &self.state.own_doc, &mut tx).await?
        {
            return Err(self.raise(alarm).await);
        }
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
        match chain.feed_page(&page, seq, self.state.device.multi_device) {
            Err(AppError::Alarm(alarm)) => return Err(self.raise(alarm).await),
            result => {
                result?;
            }
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{
        IdentityBody, IdentityPolicy, Inbox, ListedApp, RemovedApp,
    };

    use super::*;
    use crate::error::StoreError;
    use crate::store::{MemoryStore, StoreHandle};

    fn make_doc(
        key: &IdentityKey,
        generation: u64,
        version: u64,
        recovery_from: Option<u64>,
        apps: &[([u8; 16], [u8; 32])],
        removed: &[([u8; 16], u64)],
    ) -> IdentityDoc {
        let mut body = IdentityBody::first(
            key.public(),
            apps[0].0,
            Inbox::new("https://dispatch.example", [9; 32]),
            IdentityPolicy::default(),
        );
        body.generation = generation;
        body.version = version;
        body.recovery_from = recovery_from;
        body.apps = apps
            .iter()
            .map(|(app_id, cert)| ListedApp {
                app_id: *app_id,
                cert: *cert,
            })
            .collect();
        body.removed = removed
            .iter()
            .map(|(app_id, distrust_from)| RemovedApp {
                app_id: *app_id,
                distrust_from: *distrust_from,
            })
            .collect();
        IdentityDoc::sign(key, body).unwrap()
    }

    #[tokio::test]
    async fn test_roster_pending_removals_opening_equivocation_and_corrupt_read_without_app() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/roster", store.clone());
        let id = IdentityKey::from_secret([5; 32]);
        let app_a = [1; 16];
        let app_b = [2; 16];
        let app_c = [3; 16];
        let outsider = [9; 16];

        let opening_doc = make_doc(
            &id,
            2,
            2,
            Some(1),
            &[(app_a, [11; 32]), (app_b, [12; 32]), (app_c, [13; 32])],
            &[],
        );
        let removed_b = make_doc(
            &id,
            2,
            3,
            Some(1),
            &[(app_a, [11; 32]), (app_c, [13; 32])],
            &[(app_b, 100)],
        );
        let removed_c = make_doc(
            &id,
            2,
            4,
            Some(1),
            &[(app_a, [11; 32])],
            &[(app_b, 100), (app_c, 200)],
        );

        // Pre-opening removal recorded while still at generation 1.
        let mut tx = Tx::new("client/roster");
        stage_roster_removals(&reader, 1, &opening_doc, &removed_b, &mut tx)
            .await
            .unwrap();
        tx.commit(&store).await.unwrap();
        assert!(reader.exists(POSSIBLE_MEMBERS).await.unwrap());

        // Staging opening links pending removal of app_b and indexes removal of app_c from own_doc.
        let mut tx = Tx::new("client/roster");
        assert!(
            stage_recovery_opening(&reader, &opening_doc, &removed_c, &mut tx)
                .await
                .unwrap()
                .is_ok()
        );
        tx.commit(&store).await.unwrap();
        assert!(!reader.exists(POSSIBLE_MEMBERS).await.unwrap());

        // Reload and verify removal proofs for app_b (pending) and app_c (post-opening).
        assert_eq!(
            read_recovery_removal(&reader, &opening_doc, &app_b)
                .await
                .unwrap(),
            Some(removed_b.clone())
        );
        assert_eq!(
            read_recovery_removal(&reader, &opening_doc, &app_c)
                .await
                .unwrap(),
            Some(removed_c.clone())
        );
        assert_eq!(
            read_recovery_removal(&reader, &opening_doc, &app_a)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            read_recovery_removal(&reader, &opening_doc, &outsider)
                .await
                .unwrap(),
            None
        );

        // Equivocating opening doc at the same version raises Alarm::Equivocation.
        let mut equivocating_body = opening_doc.body().clone();
        equivocating_body.record_max_age = Some(7_200);
        let equivocating = IdentityDoc::sign(&id, equivocating_body).unwrap();
        let mut tx = Tx::new("client/roster");
        assert_eq!(
            stage_recovery_opening(&reader, &equivocating, &removed_c, &mut tx)
                .await
                .unwrap(),
            Err(Alarm::Equivocation { version: 2 })
        );

        // Corrupt stored removal version pointer fails closed with StoreError::Corrupt.
        let mut corrupt_tx = Tx::new("client/roster");
        corrupt_tx
            .put(&format!("loss/removed/{}", b64(&app_b)), &999u64)
            .unwrap();
        corrupt_tx.commit(&store).await.unwrap();
        assert!(matches!(
            read_recovery_removal(&reader, &opening_doc, &app_b).await,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }
}
