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
use pubky_dispatch_core::ident::NamingKey;
use pubky_dispatch_core::keys::{AppKeys, ScopeKeys};
use pubky_dispatch_core::records::{
    AppCert, BundlePart, IdentityDoc, KeyBundle, PartReader, SkipReason, missing_keys, reader_certs,
};

use super::events::AppEvent;
use super::state::{BundleState, JoinStep, Tx, key};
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
        let client = App::client_for(&env.transport, &env.clock, &meta, &self.keys, cert)
            .map_err(|_| Refusal::BackupNamingKey)?;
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

/// Outcome of verifying and staging a batch of key bundle parts locally.
pub(super) struct KeyPartsStaged {
    /// Whether any part was skipped for a certificate or epoch not yet known to `own_doc`.
    pub(super) unknown: bool,
    /// Whether a scope key up to `own_doc.data_epoch()` is still missing after staging.
    pub(super) missing: bool,
}

/// Work out `keys_through` from held scope keys, clear a full-bundle request once nothing is
/// missing, and return whether a key is still missing up to `epoch`.
pub(super) fn refresh_key_coverage(
    bundle: &mut BundleState,
    scope_keys: &ScopeKeys,
    cert: &AppCert,
    protocols: &ProtocolSet,
    epoch: u64,
) -> bool {
    let missing = missing_keys(scope_keys, cert, &|scope| protocols.has_keys(scope), epoch);
    let through = missing
        .iter()
        .map(|gap| gap.first_epoch.saturating_sub(1))
        .min()
        .unwrap_or(epoch);
    bundle.keys_through = through;
    if missing.is_empty() {
        bundle.full_requested_ms = None;
    }
    !missing.is_empty()
}

/// Refresh `keys_through`, returning whether a scope key is still missing up to `epoch` and
/// an [`AppEvent::KeysThrough`] if coverage advanced.
pub(super) fn update_keys_through(
    bundle: &mut BundleState,
    scope_keys: &ScopeKeys,
    cert: &AppCert,
    protocols: &ProtocolSet,
    epoch: u64,
) -> (bool, Option<AppEvent>) {
    let before = bundle.keys_through;
    let missing = refresh_key_coverage(bundle, scope_keys, cert, protocols, epoch);
    let after = bundle.keys_through;
    let event = (before != after).then_some(AppEvent::KeysThrough { epoch: after });
    (missing, event)
}

/// A `key_bundle.put` for this app at service time `at`, seen in the feed: one stored at or
/// after the full-bundle request answers it, clearing the request so the subsequent fetch can
/// ask again if a key is still missing (Dispatch wire 7.4.11).
pub(crate) fn note_part_stored(bundle: &mut BundleState, at: u64) {
    if bundle
        .full_requested_ms
        .is_some_and(|requested| at >= requested)
    {
        bundle.full_requested_ms = None;
    }
}

/// Verify and merge `parts` into `scope_keys` and `tx`, refresh `bundle` coverage, stage
/// `key::BUNDLE` (and `key::REOPEN_DUE` when any new key was taken), queue commit-dependent
/// coverage progress (`KeysThrough`) on `tx`, and append observed skip warnings to `warnings`
/// before any fallible staging write so warnings survive both staging and commit failures.
#[allow(clippy::too_many_arguments)]
pub(super) fn stage_key_parts(
    parts: &[BundlePart],
    identity: [u8; 32],
    app_id: [u8; 16],
    keys: &AppKeys,
    naming: &NamingKey,
    cert: &AppCert,
    renewal: Option<&AppCert>,
    own_doc: &IdentityDoc,
    protocols: &ProtocolSet,
    scope_keys: &mut ScopeKeys,
    bundle: &mut BundleState,
    warnings: &mut Vec<AppEvent>,
    tx: &mut Tx,
) -> Result<KeyPartsStaged, AppError> {
    let mut took = false;
    let mut unknown = false;
    let bundle_before = (bundle.keys_through, bundle.full_requested_ms);
    if !parts.is_empty() {
        let renewals = renewal.map_or(&[][..], std::slice::from_ref);
        let certs = reader_certs(cert, renewals, own_doc);
        let secret = keys.bundle_secret();
        let has_keys = |scope: &str| protocols.has_keys(scope);
        let reader = PartReader {
            identity,
            app_id,
            bundle_secret: &secret,
            newest_epoch: own_doc.data_epoch(),
            certs: &certs,
            has_keys: &has_keys,
        };
        match reader.read(parts, Some(naming)) {
            Err(error) => warnings.push(AppEvent::BundlePartSkipped {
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
                    warnings.push(AppEvent::BundlePartSkipped {
                        range: skipped.range,
                        reason: skip_text(&skipped.reason),
                        alert: skipped.reason.alerts(),
                    });
                }
                for scope_key in reading.keys.keys {
                    if scope_keys
                        .get(scope_key.data_epoch, &scope_key.scope)
                        .is_none()
                    {
                        tx.put(
                            &key::scope(scope_key.data_epoch, &scope_key.scope),
                            &scope_key,
                        )?;
                        tx.arm_reload();
                        scope_keys.keys.push(scope_key);
                        took = true;
                    }
                }
            }
        }
    }
    let (missing, keys_through) =
        update_keys_through(bundle, scope_keys, cert, protocols, own_doc.data_epoch());
    if (bundle.keys_through, bundle.full_requested_ms) != bundle_before {
        tx.arm_reload();
    }
    if let Some(event) = keys_through {
        tx.report(event);
    }
    tx.put(key::BUNDLE, bundle)?;
    // The records held unreadable are owed a reopening from the commit that takes
    // the key, until one finishes.
    if took {
        tx.put(key::REOPEN_DUE, &())?;
    }
    Ok(KeyPartsStaged { unknown, missing })
}

impl App {
    /// [`App::fetch_key_bundle`] without the reopening: the commit that takes a key only
    /// marks the records held `Unreadable` as owed one ([`key::REOPEN_DUE`]). For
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
            self.ready_local().await?;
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
            let mut warnings = Vec::new();
            let staged = {
                let state = &mut *self.state;
                let renewal = state.renewal.as_ref().map(|kept| &kept.cert);
                stage_key_parts(
                    &parts,
                    state.meta.identity,
                    state.meta.app_id,
                    &state.keys,
                    &state.naming,
                    &state.cert,
                    renewal,
                    &state.own_doc,
                    &self.protocols,
                    &mut state.scope_keys,
                    &mut state.bundle,
                    &mut warnings,
                    &mut tx,
                )
            };
            // Report observed skip/security warnings before checking staging or commit results so
            // a staging error, save failure, cancellation, or uncertain outcome never hides an
            // alert; `KeysThrough` remains staged on `tx` and is delivered only once committed.
            self.events.extend(warnings);
            let staged = staged?;
            self.commit(tx).await?;
            if staged.missing && self.state.bundle.full_requested_ms.is_none() {
                self.request_full_bundle().await?;
            }
            Ok(staged.unknown)
        })
        .await
    }

    /// Ask the signer for a full bundle, once until one arrives (Dispatch spec 3.5).
    async fn request_full_bundle(&mut self) -> Result<(), AppError> {
        self.check_own_key().await?;
        let result = self.client.request_full_bundle().await;
        let requested = self.take(result).await?;
        self.bundle_asked_ms = Some(self.now());
        let mut bundle = self.state.bundle.clone();
        bundle.full_requested_ms = Some(requested);
        let mut tx = self.tx()?;
        tx.put(key::BUNDLE, &bundle)?;
        tx.report(AppEvent::FullBundleRequested);
        self.commit(tx).await?;
        self.state.bundle = bundle;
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
    ///
    /// Returns whether key parts were fetched, signalling the caller to run
    /// [`App::reopen_if_due`] outside `keys.rs`.
    pub(crate) async fn ensure_scope_keys(&mut self) -> Result<bool, AppError> {
        let state = &mut *self.state;
        let (_, event) = update_keys_through(
            &mut state.bundle,
            &state.scope_keys,
            &state.cert,
            &self.protocols,
            state.own_doc.data_epoch(),
        );
        if let Some(event) = event {
            self.events.push(event);
        }
        if self.state.join == JoinStep::Registered {
            // Boxed, as `App::receive_inner` says: every read awaits this step.
            Box::pin(self.take_keys_after_join()).await?;
        }
        if self.key_parts_owed() {
            self.fetch_key_parts().await?;
            return Ok(true);
        }
        Ok(false)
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

    /// The keys missing through `through`.
    fn key_gaps_through(&self, through: u64) -> KeyGaps {
        let gaps = missing_keys(
            &self.state.scope_keys,
            &self.state.cert,
            &|scope| self.protocols.has_keys(scope),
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
            .feed
            .parked()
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::message::Message;
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityPolicy, Inbox, KeyBundleContents, ListedApp,
    };

    use super::*;
    use crate::app::protocol::{
        LocalWrite, MissedEntries, Protocol, ReceivedMessage, ResendNeeded, StoreFailure,
    };
    use crate::store::{MemoryStore, StoreHandle};

    struct SampleProtocol;

    impl Protocol for SampleProtocol {
        fn name(&self) -> String {
            "sample".into()
        }
        fn has_keys(&self, scope: &str) -> bool {
            scope == "sample"
        }
        fn sent_between_own_apps(&self, _kind: &str) -> bool {
            false
        }
        fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
            Ok(())
        }
        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }
        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn test_keys_stage_key_parts_unknown_skip_dedup_and_coverage() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let id_key = IdentityKey::from_secret([31; 32]);
        let app_keys = AppKeys::from_secrets([32; 32], [33; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let unknown_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                200,
                20_000,
            ),
        )
        .unwrap();
        let mut body = IdentityBody::first(
            id_key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", [9; 32]),
            IdentityPolicy::default(),
        );
        body.data_epoch = 2;
        body.apps.push(ListedApp {
            app_id: cert.app_id(),
            cert: cert.hash(),
        });
        let doc = IdentityDoc::sign(&id_key, body).unwrap();
        let naming = id_key.naming_key();
        let protocols = ProtocolSet::new(vec![Arc::new(SampleProtocol)]).unwrap();

        // Part 1 covers epoch 1 for `cert`; Part 2 is for `unknown_cert` (epoch 2).
        let part1 = BundlePart {
            bundle: KeyBundle::seal(
                &id_key,
                &cert,
                &KeyBundleContents {
                    naming_key: naming.clone(),
                    cert: cert.hash(),
                    first_epoch: 1,
                    last_epoch: 1,
                    keys: ScopeKeys::derive_range(&id_key, &["sample".into()], 1, 1),
                },
            )
            .unwrap(),
            first_epoch: 1,
            last_epoch: 1,
        };
        let part_unknown = BundlePart {
            bundle: KeyBundle::seal(
                &id_key,
                &unknown_cert,
                &KeyBundleContents {
                    naming_key: naming.clone(),
                    cert: unknown_cert.hash(),
                    first_epoch: 2,
                    last_epoch: 2,
                    keys: ScopeKeys::derive_range(&id_key, &["sample".into()], 2, 2),
                },
            )
            .unwrap(),
            first_epoch: 2,
            last_epoch: 2,
        };

        let mut scope_keys = ScopeKeys::default();
        let mut bundle = BundleState {
            keys_through: 0,
            full_requested_ms: Some(500),
        };
        let mut tx = Tx::new("client/k");
        let mut warnings = Vec::new();
        let staged = stage_key_parts(
            &[part1.clone(), part_unknown],
            id_key.public(),
            cert.app_id(),
            &app_keys,
            &naming,
            &cert,
            None,
            &doc,
            &protocols,
            &mut scope_keys,
            &mut bundle,
            &mut warnings,
            &mut tx,
        )
        .unwrap();
        assert!(staged.unknown);
        assert!(staged.missing);
        assert_eq!(bundle.keys_through, 1);
        assert_eq!(bundle.full_requested_ms, Some(500));
        assert_eq!(tx.pending_state(key::REOPEN_DUE), Some(true));
        let queued = reported(&mut tx);
        assert_eq!(queued, vec![AppEvent::KeysThrough { epoch: 1 }]);
        assert!(
            warnings
                .iter()
                .any(|e| matches!(e, AppEvent::BundlePartSkipped { alert: false, .. }))
        );
        tx.commit(&store).await.unwrap();

        // Boundary check on `note_part_stored`: before request keeps it; at request clears it.
        note_part_stored(&mut bundle, 499);
        assert_eq!(bundle.full_requested_ms, Some(500));
        note_part_stored(&mut bundle, 500);
        assert_eq!(bundle.full_requested_ms, None);

        // Re-staging identical part1 deduplicates keys and does NOT re-stage REOPEN_DUE.
        let mut tx = Tx::new("client/k");
        let mut warnings2 = Vec::new();
        let staged2 = stage_key_parts(
            &[part1],
            id_key.public(),
            cert.app_id(),
            &app_keys,
            &naming,
            &cert,
            None,
            &doc,
            &protocols,
            &mut scope_keys,
            &mut bundle,
            &mut warnings2,
            &mut tx,
        )
        .unwrap();
        assert!(!staged2.unknown);
        assert!(staged2.missing);
        assert!(warnings2.is_empty());
        assert_eq!(tx.pending_state(key::REOPEN_DUE), None);
        assert!(reported(&mut tx).is_empty());

        // Delivering epoch 2 completes coverage and clears any outstanding full-bundle request.
        bundle.full_requested_ms = Some(900);
        let part2 = BundlePart {
            bundle: KeyBundle::seal(
                &id_key,
                &cert,
                &KeyBundleContents {
                    naming_key: naming.clone(),
                    cert: cert.hash(),
                    first_epoch: 2,
                    last_epoch: 2,
                    keys: ScopeKeys::derive_range(&id_key, &["sample".into()], 2, 2),
                },
            )
            .unwrap(),
            first_epoch: 2,
            last_epoch: 2,
        };
        let mut tx = Tx::new("client/k");
        let mut warnings3 = Vec::new();
        let staged3 = stage_key_parts(
            &[part2],
            id_key.public(),
            cert.app_id(),
            &app_keys,
            &naming,
            &cert,
            None,
            &doc,
            &protocols,
            &mut scope_keys,
            &mut bundle,
            &mut warnings3,
            &mut tx,
        )
        .unwrap();
        assert!(!staged3.missing);
        assert!(warnings3.is_empty());
        assert_eq!(bundle.keys_through, 2);
        assert_eq!(bundle.full_requested_ms, None);
        assert!(reported(&mut tx).contains(&AppEvent::KeysThrough { epoch: 2 }));
    }

    fn reported(tx: &mut Tx) -> Vec<AppEvent> {
        let mut next_duty = 0;
        let mut events = crate::app::duty_delivery::EventDelivery::default();
        let epoch = crate::app::state::DutyEpoch {
            epoch: [0; crate::app::events::EPOCH_LEN],
        };
        tx.take_duties().apply(&mut next_duty, epoch, &mut events);
        events.pending().to_vec()
    }

    #[tokio::test]
    async fn test_stage_key_parts_reports_events_only_after_commit_and_arms_reload_on_drop() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, StateStore};

        let id_key = IdentityKey::from_secret([61; 32]);
        let app_keys = AppKeys::from_secrets([62; 32], [63; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let unknown_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                200,
                20_000,
            ),
        )
        .unwrap();
        let mut body = IdentityBody::first(
            id_key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", [9; 32]),
            IdentityPolicy::default(),
        );
        body.data_epoch = 2;
        body.apps.push(ListedApp {
            app_id: cert.app_id(),
            cert: cert.hash(),
        });
        let doc = IdentityDoc::sign(&id_key, body).unwrap();
        let naming = id_key.naming_key();
        let protocols = ProtocolSet::new(vec![Arc::new(SampleProtocol)]).unwrap();
        let parts = [
            BundlePart {
                bundle: KeyBundle::seal(
                    &id_key,
                    &cert,
                    &KeyBundleContents {
                        naming_key: naming.clone(),
                        cert: cert.hash(),
                        first_epoch: 1,
                        last_epoch: 1,
                        keys: ScopeKeys::derive_range(&id_key, &["sample".into()], 1, 1),
                    },
                )
                .unwrap(),
                first_epoch: 1,
                last_epoch: 1,
            },
            BundlePart {
                bundle: KeyBundle::seal(
                    &id_key,
                    &unknown_cert,
                    &KeyBundleContents {
                        naming_key: naming.clone(),
                        cert: unknown_cert.hash(),
                        first_epoch: 2,
                        last_epoch: 2,
                        keys: ScopeKeys::derive_range(&id_key, &["sample".into()], 2, 2),
                    },
                )
                .unwrap(),
                first_epoch: 2,
                last_epoch: 2,
            },
        ];

        let backing = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            "client/keys-tx".to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [6; EPOCH_LEN],
        };

        // 1. Dropping an uncommitted `tx` after `stage_key_parts` arms reload, withholds
        // `KeysThrough`, and still records observed skip warnings independently.
        let mut scope_keys = ScopeKeys::default();
        let mut bundle = BundleState::default();
        let mut drop_warnings = Vec::new();
        {
            let mut tx = session.tx();
            stage_key_parts(
                &parts,
                id_key.public(),
                cert.app_id(),
                &app_keys,
                &naming,
                &cert,
                None,
                &doc,
                &protocols,
                &mut scope_keys,
                &mut bundle,
                &mut drop_warnings,
                &mut tx,
            )
            .unwrap();
        }
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert!(matches!(
            drop_warnings.as_slice(),
            [AppEvent::BundlePartSkipped { alert: false, .. }]
        ));
        assert!(!session.reader().exists(key::BUNDLE).await.unwrap());
        assert!(!session.reader().exists(key::REOPEN_DUE).await.unwrap());

        // 2. Failed save (`Unavailable`) and uncertain save (`StoreError::Unknown`) both set
        // reload needed, report observed `BundlePartSkipped` warnings (`alert: true`), and
        // withhold `KeysThrough` until a confirmed commit.
        let wrong_naming_part = BundlePart {
            bundle: KeyBundle::seal(
                &id_key,
                &cert,
                &KeyBundleContents {
                    naming_key: NamingKey::from_bytes([9; 32]),
                    cert: cert.hash(),
                    first_epoch: 2,
                    last_epoch: 2,
                    keys: ScopeKeys::derive_range(&id_key, &["sample".into()], 2, 2),
                },
            )
            .unwrap(),
            first_epoch: 2,
            last_epoch: 2,
        };
        session.clear_reloaded();
        let mut scope_keys = ScopeKeys::default();
        let mut bundle = BundleState::default();
        let mut tx = session.tx();
        let mut failed_warnings = Vec::new();
        stage_key_parts(
            &[parts[0].clone(), wrong_naming_part.clone()],
            id_key.public(),
            cert.app_id(),
            &app_keys,
            &naming,
            &cert,
            None,
            &doc,
            &protocols,
            &mut scope_keys,
            &mut bundle,
            &mut failed_warnings,
            &mut tx,
        )
        .unwrap();
        events.extend(failed_warnings);
        let err = session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert_eq!(events.pending().len(), 1);
        assert!(matches!(
            events.pending()[0],
            AppEvent::BundlePartSkipped { alert: true, .. }
        ));
        assert!(!session.reader().exists(key::BUNDLE).await.unwrap());

        // Uncertain outcome (`StoreError::Unknown`): alert still delivered, `KeysThrough` withheld.
        let unknown_backing = Arc::new(MemoryStore::new());
        let unknown_fault = Arc::new(FaultStore::new(
            Arc::clone(&unknown_backing) as Arc<dyn StateStore>,
            Fault::FailAfter(1),
        ));
        let mut unknown_session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&unknown_fault) as Arc<dyn StateStore>),
            "client/keys-unknown".to_owned(),
        );
        let mut unknown_events = EventDelivery::default();
        let mut unknown_next_duty = 1u64;
        let mut unknown_scope_keys = ScopeKeys::default();
        let mut unknown_bundle = BundleState::default();
        let mut unknown_tx = unknown_session.tx();
        let mut unknown_warnings = Vec::new();
        stage_key_parts(
            &[parts[0].clone(), wrong_naming_part],
            id_key.public(),
            cert.app_id(),
            &app_keys,
            &naming,
            &cert,
            None,
            &doc,
            &protocols,
            &mut unknown_scope_keys,
            &mut unknown_bundle,
            &mut unknown_warnings,
            &mut unknown_tx,
        )
        .unwrap();
        unknown_events.extend(unknown_warnings);
        let unknown_err = unknown_session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut unknown_next_duty,
                duty_epoch,
                &mut unknown_events,
            )
            .commit(unknown_tx)
            .await
            .unwrap_err();
        assert!(matches!(unknown_err, AppError::Store(StoreError::Unknown)));
        assert!(unknown_session.needs_reload());
        assert_eq!(unknown_events.pending().len(), 1);
        assert!(matches!(
            unknown_events.pending()[0],
            AppEvent::BundlePartSkipped { alert: true, .. }
        ));

        // 3. Reload and clean replay commits keys/bundle/reopen and delivers `KeysThrough` once
        // without duplicating the earlier alert.
        session.clear_reloaded();
        let mut scope_keys = ScopeKeys::default();
        let mut bundle = BundleState::default();
        let mut tx = session.tx();
        let mut ok_warnings = Vec::new();
        stage_key_parts(
            &parts[..1],
            id_key.public(),
            cert.app_id(),
            &app_keys,
            &naming,
            &cert,
            None,
            &doc,
            &protocols,
            &mut scope_keys,
            &mut bundle,
            &mut ok_warnings,
            &mut tx,
        )
        .unwrap();
        assert!(ok_warnings.is_empty());
        events.extend(ok_warnings);
        session
            .test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            )
            .commit(tx)
            .await
            .unwrap();
        assert!(!session.needs_reload());
        assert!(session.reader().exists(key::REOPEN_DUE).await.unwrap());
        assert_eq!(
            session
                .reader()
                .get::<BundleState>(key::BUNDLE)
                .await
                .unwrap(),
            Some(BundleState {
                keys_through: 1,
                full_requested_ms: None,
            })
        );
        assert_eq!(events.pending().len(), 2);
        assert!(matches!(
            events.pending()[0],
            AppEvent::BundlePartSkipped { alert: true, .. }
        ));
        assert_eq!(events.pending()[1], AppEvent::KeysThrough { epoch: 1 });
    }
}
