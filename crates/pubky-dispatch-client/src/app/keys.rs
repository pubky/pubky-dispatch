//! Key bundles and scope keys (Dispatch spec 3.5; Dispatch wire 3.5, 7.4.11).
//!
//! The app fetches its key bundle parts and reads them with the core's [`PartReader`]: a
//! list out of order or overlapping is refused whole; a part that doesn't verify or open,
//! is relabelled, holds a key after the next data epoch, carries another naming key (an
//! alert), names a certificate the app doesn't take parts for, or holds other keys than its
//! certificate's keyed scopes over its range is skipped. The keys of the parts taken are
//! merged, each kept as its own record.
//!
//! Afterwards the app works out `keys_through`, the newest data epoch through which it
//! holds every scope key, and asks once for a full bundle when it still lacks a key for an
//! epoch up to the current one; the request clears once nothing is missing.
//!
//! A part stored after the request, seen in the feed, also clears it: it is the signer's
//! answer, so a key still missing once that part is read is asked for again (Dispatch wire
//! 7.4.11). Otherwise a request kept while the parts that answered it went, such as one a
//! backup carried into a restore, would never be made again. A restore drops the request
//! the backup holds: its answer may have been read and dropped by the device the backup
//! came from, leaving the feed only stubs, so the first read asks again if a key is missing.
//! Taking a certificate drops it too: the app skipped the parts made for that certificate
//! until its own `identity.json` listed it, so it fetches them before it asks again
//! ([`App::key_parts_owed`]).
//! So the app asks at most once per part stored after its last request: the signer's
//! answers, not a clock, pace the requests, and while no part arrives a request again would
//! keep the service's first time and tell the signer nothing new.
//!
//! One case reads no feed: a read whose owed listing waits for a scope key ends before the
//! feed, so the part that answers a request never shows, and the request never clears.
//! There the app asks again once [`KEY_REQUEST_RETRY_MS`] has passed since it last asked,
//! in case the answer lacked the key and the service ended the request. The time is kept
//! in memory only: a restart may ask once more.

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::records::{
    AppCert, BundlePart, IdentityDoc, KeyBundle, PartReader, SkipReason, missing_keys, reader_certs,
};

use super::events::AppEvent;
use super::state::{JoinStep, key};
use super::{App, AppBackup, AppEnv, AppError, ProtocolSet, Refusal};

/// How often, at most, an app whose owed listing waits for a scope key asks for its full
/// key bundle again: an hour on the device clock, the app's choice.
pub(crate) const KEY_REQUEST_RETRY_MS: u64 = 60 * 60 * 1000;

/// Keep a sealed part of the verified approval for offline restore (Dispatch spec 12.4).
pub(super) fn approval_naming_part(approval: &[u8]) -> Result<KeyBundle, AppError> {
    #[derive(serde::Deserialize)]
    struct Parts {
        bundles: Vec<BundlePart>,
    }
    serde_json::from_slice::<Parts>(approval)
        .ok()
        .and_then(|parts| parts.bundles.into_iter().next())
        .map(|part| part.bundle)
        .ok_or_else(|| Refusal::BackupNamingKey.into())
}

impl AppBackup {
    /// Authenticate the stable naming key from the backup's carried bundle part offline
    /// (Dispatch spec 12.4, wire 3.5). The carried signature can predate a certificate renewal.
    pub(super) fn carried_naming_part(
        &self,
        cert: &AppCert,
    ) -> Result<Option<KeyBundle>, AppError> {
        let Some(part) = &self.naming_part else {
            return Ok(None);
        };
        let secret = self.keys.bundle_secret();
        let contents = part
            .open(&cert.identity(), &cert.app_id(), &secret)
            .map_err(|_| Refusal::BackupNamingKey)?;
        if contents.naming_key == self.naming {
            Ok(Some(part.clone()))
        } else {
            Err(Refusal::BackupNamingKey.into())
        }
    }

    /// Authenticate the stable naming key from the Dispatch when a fresh backup carries no
    /// signed bundle part (Dispatch wire 3.5, 7.4.11).
    pub(super) async fn fetch_naming_part(
        &self,
        env: &AppEnv,
        protocols: &ProtocolSet,
        cert: &AppCert,
        renewals: &[AppCert],
        doc: &IdentityDoc,
    ) -> Result<KeyBundle, AppError> {
        let secret = self.keys.bundle_secret();
        // Send credentials only to the service the signed identity document names.
        let mut meta = self.meta.clone();
        meta.origin.clone_from(&doc.inbox().url);
        meta.service_key = doc.inbox().service_key;
        let client =
            App::client_for(env, &meta, &self.keys, cert).map_err(|_| Refusal::BackupNamingKey)?;
        let answer = client.keys().await.map_err(|_| Refusal::BackupNamingKey)?;
        let parts = bundle_parts(answer);
        let certs = reader_certs(cert, renewals, doc);
        let reader = PartReader {
            identity: cert.identity(),
            app_id: cert.app_id(),
            bundle_secret: &secret,
            newest_epoch: doc.data_epoch(),
            certs: &certs,
            has_keys: &|scope| protocols.has_keys(scope),
        };
        let reading = reader
            .read(&parts, Some(&self.naming))
            .map_err(|_| Refusal::BackupNamingKey)?;
        if reading.alerts() {
            return Err(Refusal::BackupNamingKey.into());
        }
        parts
            .into_iter()
            .find(|part| reading.taken.first() == Some(&part.range()))
            .map(|part| part.bundle)
            .ok_or_else(|| Refusal::BackupNamingKey.into())
    }
}

fn bundle_parts(answer: crate::client::answers::KeysAnswer) -> Vec<BundlePart> {
    answer
        .bundles
        .into_iter()
        .map(|stored| BundlePart {
            bundle: stored.bundle,
            first_epoch: stored.first_epoch,
            last_epoch: stored.last_epoch,
        })
        .collect()
}

impl App {
    /// Fetch, read and merge the app's key bundle parts (Dispatch wire 7.4.11), then ask for a
    /// full bundle if a key is still missing, and reopen the records held `Unreadable` that
    /// a key taken opens: a reopening that fails stays owed and is reported
    /// ([`super::AppEvent::ReopeningOwed`]), never this call's error, but for an alarm.
    ///
    /// # Errors
    ///
    /// [`Refusal::Stopped`] or [`Refusal::Left`] for a stopped or departed app; a failed
    /// call or commit; an alarm, the reopening's included. A `404` (no part stored) isn't
    /// one, unless it says that the service doesn't host the account.
    ///
    /// [`Refusal::Stopped`]: super::Refusal::Stopped
    /// [`Refusal::Left`]: super::Refusal::Left
    pub async fn fetch_key_bundle(&mut self) -> Result<(), AppError> {
        Box::pin(async move {
            self.fetch_key_parts().await?;
            self.reopen_if_due().await
        })
        .await
    }

    /// [`App::fetch_key_bundle`] without the reopening: the commit that takes a key only
    /// marks the records held `Unreadable` as owed one ([`super::records::REOPEN_DUE`]). For
    /// a fetch made while a page's writes are open, which may hold a record taken
    /// `Unreadable` that the store doesn't show yet: the read reopens once they are
    /// committed. Returns whether it skipped a part that a newer own `identity.json` than the
    /// one held may explain ([`App::read_key_parts`]).
    pub(crate) async fn fetch_key_parts(&mut self) -> Result<bool, AppError> {
        let parts = self.stored_key_parts().await?;
        self.read_key_parts(parts).await
    }

    /// The app's key bundle parts at the service (Dispatch wire 7.4.11): none for a `404`, but
    /// for one that says the service doesn't host the account. That tells nothing of the parts,
    /// so whatever is owed them stays owed.
    async fn stored_key_parts(&mut self) -> Result<Vec<BundlePart>, AppError> {
        Box::pin(async move {
            self.ready_local_unless_page_open().await?;
            // A full-bundle request is a write through the service (Dispatch spec 3.5).
            self.refuse_when_halted()?;
            let result = self.client.keys().await;
            match self.take(result).await {
                Ok(answer) => Ok(bundle_parts(answer)),
                Err(AppError::Dispatch(error)) if error.is_not_hosted() => {
                    Err(AppError::Dispatch(error))
                }
                Err(error) if error.code() == Some(ErrorCode::NotFound) => Ok(Vec::new()),
                Err(error) => Err(error),
            }
        })
        .await
    }

    /// Read and merge `parts`, then ask for a full bundle if a key is still missing. Returns
    /// whether a part was skipped for a certificate or a data epoch the app doesn't know: a
    /// newer own `identity.json` than the one held may name it (Dispatch wire 3.5 "Reading").
    async fn read_key_parts(&mut self, parts: Vec<BundlePart>) -> Result<bool, AppError> {
        Box::pin(async move {
            let mut tx = self.tx()?;
            let mut took = false;
            let mut unknown = false;
            if !parts.is_empty() {
                let renewals = self.kept_renewal().map_or(&[][..], std::slice::from_ref);
                let certs = reader_certs(&self.state.cert, renewals, &self.state.own_doc);
                let secret = self.state.keys.bundle_secret();
                let protocols = self.protocols.clone();
                let has_keys = |scope: &str| protocols.has_keys(scope);
                let reader = PartReader {
                    identity: self.state.meta.identity,
                    app_id: self.state.meta.app_id,
                    bundle_secret: &secret,
                    newest_epoch: self.state.own_doc.data_epoch(),
                    certs: &certs,
                    has_keys: &has_keys,
                };
                match reader.read(&parts, Some(&self.state.naming)) {
                    Err(error) => self.events.push(AppEvent::BundlePartSkipped {
                        range: (0, 0),
                        reason: error.to_string(),
                        alert: false,
                    }),
                    Ok(reading) => {
                        for skipped in &reading.skipped {
                            unknown |= matches!(
                                skipped.reason,
                                SkipReason::UnknownCert | SkipReason::AfterNextEpoch
                            );
                            self.events.push(AppEvent::BundlePartSkipped {
                                range: skipped.range,
                                reason: skip_text(&skipped.reason),
                                alert: skipped.reason.alerts(),
                            });
                        }
                        for scope_key in reading.keys.keys {
                            if self
                                .state
                                .scope_keys
                                .get(scope_key.data_epoch, &scope_key.scope)
                                .is_none()
                            {
                                tx.put(
                                    &key::scope(scope_key.data_epoch, &scope_key.scope),
                                    &scope_key,
                                )?;
                                self.state.scope_keys.keys.push(scope_key);
                                took = true;
                            }
                        }
                    }
                }
            }
            let missing = self.update_keys_through();
            tx.put(key::BUNDLE, &self.state.bundle)?;
            // The records held unreadable are owed a reopening from the commit that takes
            // the key, until one finishes.
            if took {
                tx.put(super::records::REOPEN_DUE, &())?;
            }
            self.commit(tx).await?;
            if missing && self.state.bundle.full_requested_ms.is_none() {
                self.request_full_bundle().await?;
            }
            Ok(unknown)
        })
        .await
    }

    fn update_keys_through(&mut self) -> bool {
        let before = self.state.bundle.keys_through;
        let missing = self.refresh_key_coverage();
        let epoch = self.state.bundle.keys_through;
        if before != epoch {
            self.events.push(AppEvent::KeysThrough { epoch });
        }
        missing
    }

    /// Work out `keys_through` from the keys held, clear a full-bundle request that nothing
    /// lacks any more, and return whether a key is missing up to the current epoch.
    pub(super) fn refresh_key_coverage(&mut self) -> bool {
        let epoch = self.state.own_doc.data_epoch();
        let protocols = self.protocols.clone();
        let missing = missing_keys(
            &self.state.scope_keys,
            &self.state.cert,
            &|scope| protocols.has_keys(scope),
            epoch,
        );
        let through = missing
            .iter()
            .map(|gap| gap.first_epoch.saturating_sub(1))
            .min()
            .unwrap_or(epoch);
        self.state.bundle.keys_through = through;
        if missing.is_empty() {
            self.state.bundle.full_requested_ms = None;
        }
        !missing.is_empty()
    }

    /// A `key_bundle.put` for this app at service time `at`, seen in the feed: one stored at
    /// or after the full-bundle request answers it, so the request clears, and the fetch the
    /// part leads to asks again if a key is still missing (Dispatch wire 7.4.11). The fetch's
    /// commit keeps the cleared request. A part stored in the same millisecond as the
    /// request counts as after it: the error is one more request.
    pub(crate) fn part_stored(&mut self, at: u64) {
        if self
            .state
            .bundle
            .full_requested_ms
            .is_some_and(|requested| at >= requested)
        {
            self.state.bundle.full_requested_ms = None;
        }
    }

    /// Ask the signer for a full bundle, once until one arrives (Dispatch spec 3.5).
    async fn request_full_bundle(&mut self) -> Result<(), AppError> {
        self.check_own_key().await?;
        let result = self.client.request_full_bundle().await;
        let requested = self.take(result).await?;
        self.state.bundle.full_requested_ms = Some(requested);
        self.bundle_asked_ms = Some(self.now());
        let mut tx = self.tx()?;
        tx.put(key::BUNDLE, &self.state.bundle)?;
        self.commit(tx).await?;
        self.events.push(AppEvent::FullBundleRequested);
        Ok(())
    }

    /// While an owed listing waits for a scope key: ask for the full bundle again once
    /// [`KEY_REQUEST_RETRY_MS`] has passed since this app last asked, a request still
    /// outstanding included (Dispatch wire 7.4.11).
    pub(crate) async fn ask_again_while_a_listing_waits(&mut self) -> Result<(), AppError> {
        let now = self.now();
        if self
            .bundle_asked_ms
            .is_some_and(|at| at <= now && now - at < KEY_REQUEST_RETRY_MS)
        {
            return Ok(());
        }
        self.request_full_bundle().await
    }

    /// Fetch the bundle when a key up to the current data epoch is missing and no full
    /// bundle is asked for yet (Dispatch spec 3.5: an app that doesn't hold the current key
    /// reads older data but writes no sealed data until it has it). A part stored later
    /// shows in the feed, which fetches it, and those stored before the app's first
    /// registration are taken here, once.
    pub(crate) async fn ensure_scope_keys(&mut self) -> Result<(), AppError> {
        self.update_keys_through();
        if self.state.join == JoinStep::Registered {
            // Boxed, as `App::receive_inner` says: every read awaits this step.
            Box::pin(self.take_keys_after_join()).await?;
        }
        if self.key_parts_owed() {
            self.fetch_key_bundle().await?;
        }
        Ok(())
    }

    /// Once, before the app's cursor first moves: take the key bundle parts stored for it
    /// before its first registration at a service. Its feed starts there, past them, and the
    /// service drops them once the cursor moves (Dispatch spec 3.5, wire 6.2
    /// `key_bundle.put`): asked for later, they are gone, and the app waits for the signer to
    /// answer a full-bundle request.
    ///
    /// Every app asks: a rotation stores its parts before it delivers the version that makes
    /// their epoch current (Dispatch spec 3.2, 12.2 steps 2 and 3), so until then nothing else
    /// the service answers shows that there are any.
    ///
    /// The parts are read as at any fetch, all of them, so an answer the app refuses as a whole
    /// is refused here too. A part for a renewal is skipped: the feed brings the renewal, then
    /// its parts (Dispatch wire 3.5 "Reading", 3.8).
    async fn take_keys_after_join(&mut self) -> Result<(), AppError> {
        let (identity, me) = (self.state.meta.identity, self.state.meta.app_id);
        let cert = self.state.cert.hash();
        let secret = self.state.keys.bundle_secret();
        let parts = self.stored_key_parts().await?;
        // A part goes no further than the epoch after the document's it is read with (Dispatch
        // wire 3.5), and the feed doesn't bring the versions delivered before the registration.
        // It does bring a renewal's version, so only a part for the certificate presented has
        // the document read here.
        let next = self.state.own_doc.data_epoch().saturating_add(1);
        let ahead = parts.iter().any(|part| {
            part.last_epoch > next && {
                let opened = part.bundle.open(&identity, &me, &secret);
                opened.is_ok_and(|contents| contents.cert == cert)
            }
        });
        if ahead {
            let doc = self.read_own_directory().await?.directory.identity;
            if doc.generation() == self.state.meta.generation && doc.listed_cert(&me) == Some(cert)
            {
                self.commit_own_copy(doc, None, |_| Ok(())).await?;
            }
        }
        if !parts.is_empty() {
            self.read_key_parts(parts).await?;
        }
        let mut tx = self.tx()?;
        tx.put(key::JOIN, &JoinStep::Done)?;
        self.commit(tx).await?;
        self.state.join = JoinStep::Done;
        Ok(())
    }

    /// Whether [`App::ensure_scope_keys`] has a fetch to make. Until it is made the service
    /// isn't given a later cursor: a move past a part the app hasn't read, such as one made
    /// for a certificate it took only after that part, lets the service drop it (Dispatch
    /// spec 3.5, wire 3.5 "Reading", 6.2 `cursor.set`).
    pub(crate) fn key_parts_owed(&self) -> bool {
        let has_keys = |scope: &str| self.protocols.has_keys(scope);
        let epoch = self.state.own_doc.data_epoch();
        self.state.join == JoinStep::Registered
            || self.state.bundle.full_requested_ms.is_none()
                && !missing_keys(&self.state.scope_keys, &self.state.cert, &has_keys, epoch)
                    .is_empty()
    }
}

/// The data epochs at which the app lacks a scope key its certificate is given (Dispatch
/// spec 3.5), as ranges, from epoch 1 through the epoch they were worked out to.
pub(crate) struct KeyGaps {
    gaps: Vec<(u64, u64)>,
}

impl KeyGaps {
    /// Whether a key of `data_epoch` is missing.
    pub(crate) fn covers(&self, data_epoch: u64) -> bool {
        self.gaps
            .iter()
            .any(|(first, last)| *first <= data_epoch && data_epoch <= *last)
    }
}

impl App {
    /// The keys missing through `through`.
    fn key_gaps_through(&self, through: u64) -> KeyGaps {
        let protocols = self.protocols.clone();
        let gaps = missing_keys(
            &self.state.scope_keys,
            &self.state.cert,
            &|scope| protocols.has_keys(scope),
            through,
        )
        .iter()
        .map(|gap| (gap.first_epoch, gap.last_epoch))
        .collect();
        KeyGaps { gaps }
    }

    /// The keys missing through the current data epoch, or the highest epoch an entry stored
    /// locally waits for ([`super::ParkReason::AwaitingKey`]) when that is later.
    pub(crate) fn key_gaps(&self) -> KeyGaps {
        let through = self
            .state
            .parked
            .values()
            .filter_map(|stored| stored.reason.awaited_epoch())
            .fold(self.state.own_doc.data_epoch(), u64::max);
        self.key_gaps_through(through)
    }

    /// How many scope keys the app holds: it only grows while the app runs, a key once taken
    /// being kept until the app leaves.
    pub(crate) fn keys_held(&self) -> u64 {
        u64::try_from(self.state.scope_keys.keys.len()).unwrap_or(u64::MAX)
    }

    /// Whether the app holds every key of `data_epoch` its certificate is given.
    pub(crate) fn holds_epoch_keys(&self, data_epoch: u64) -> bool {
        let through = data_epoch.max(self.state.own_doc.data_epoch());
        !self.key_gaps_through(through).covers(data_epoch)
    }

    /// Whether fetching the key bundle now may bring a key of `data_epoch` (Dispatch spec
    /// 3.5): one is missing at that epoch, which is the current one or before it, and no
    /// full bundle is asked for. While one is asked for, the signer's answer comes as a part
    /// the feed shows, which fetches it; a later epoch's keys come once the epoch rises.
    pub(crate) fn key_may_come_by_fetch(&self, data_epoch: u64) -> bool {
        data_epoch <= self.state.own_doc.data_epoch()
            && self.state.bundle.full_requested_ms.is_none()
            && !self.holds_epoch_keys(data_epoch)
    }
}

fn skip_text(reason: &SkipReason) -> String {
    match reason {
        SkipReason::Unverified => "the identity key's signature doesn't verify".into(),
        SkipReason::Unopened(why) => format!("doesn't open: {why}"),
        SkipReason::Relabelled => "its sealed range isn't the range it names".into(),
        SkipReason::AfterNextEpoch => "a key after the next data epoch".into(),
        SkipReason::OtherNamingKey => "another naming key than the identity's".into(),
        SkipReason::UnknownCert => "made for a certificate the app doesn't take parts for".into(),
        SkipReason::WrongKeys(why) => format!("not its certificate's keys: {why}"),
    }
}
