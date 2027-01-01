//! Restoring the app from a backup (Dispatch spec 12.4).
//!
//! [`App::restore_commit`] checks a backup and builds the app and the one commit that
//! installs it, and writes nothing itself. [`App::restore`] commits what it built; a backup
//! just taken is checked by building its restore the same way ([`App::backup`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use pubky_dispatch_core::ident::NamingKey;
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::records::{
    AppCert, AppRecord, CLOCK_TOLERANCE_MS, IdentityDoc, KeyBundle, ReceiveKeyBody,
    ReceiveKeyRecord,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::chain::ChainView;
use super::state::{
    BundleState, Cursor, HeldKey, JoinStep, Meta, ParkedEntry, Processed, Reader, RestorePending,
    RestoreState, Tx, key,
};
use super::{
    App, AppBackup, AppConfig, AppEnv, AppError, AppEvent, AppParts, AppState, BeyondCursor,
    FIRST_DUTY, FIRST_STORED_ID, ListsLeftOut, LocalView, LocalWrite, MadeBy, ProtocolLayer,
    ProtocolSet, Refusal, RestoreContext, checked, context, corrupt, deletion, display, events,
    feed, health, held_cursor, history, identity, next_stored_id, own_record, parked, protocols,
    provider, put_back, record_members, records, recovery, seen_marks, send, state, unverified,
    writer_certs,
};
use crate::clock::Clock;
use crate::error::StoreError;
use crate::store::{StoreHandle, client_namespace};

/// A restore, built: the app and its one commit, or the error of a write the store can't
/// take in one batch: of the backup's own state, or of what a restore in place carries
/// beside it ([`Refusal::CarriedTooLarge`]).
pub(super) enum Restorable {
    /// The app, its commit, and the seen marks it left out.
    Ready(Box<App>, Tx, seen_marks::Installed),
    /// Fresh restore whose backup carries no signed bundle part: the caller must fetch one
    /// from the Dispatch before retrying the offline build (Dispatch spec 12.4).
    NeedsNamingPart {
        cert: Box<AppCert>,
        accepted_cert: Option<Box<AppCert>>,
        own_doc: Box<IdentityDoc>,
    },
    TooLarge(AppError),
    CarriedTooLarge {
        duty_events: u64,
        owed_calls: u64,
    },
}

/// How a restore's build treats the protocol's check of its layer: in full, for a restore
/// and a layered backup, or, for a plain backup's own check, only for the sizes, a refusal
/// counting as no layer writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LayerCheck {
    /// A restore, of the backup with this hash ([`AppBackup::hash`]).
    Install([u8; 32]),
    Full,
    SizesOnly,
}

impl LayerCheck {
    pub(super) fn installs(self) -> bool {
        matches!(self, Self::Install(_))
    }

    /// The hash the build writes as the backup's (`rfrom`): a check's takes the same room.
    fn source(self) -> [u8; 32] {
        match self {
            Self::Install(source) => source,
            Self::Full | Self::SizesOnly => [0; 32],
        }
    }
}

/// `env` over an empty store, as on a new device: a backup's check builds its restore there,
/// so it reads nothing of the store it was taken from (Dispatch spec 12.4).
pub(super) fn on_empty_store(env: &AppEnv) -> AppEnv {
    let mut empty = env.clone();
    empty.store = StoreHandle::inline(Arc::new(crate::store::MemoryStore::new()));
    empty
}

/// The error of building a restore's commit: [`Restorable::TooLarge`] for writes over the
/// store's sizes ([`StoreError::TooLarge`]), which [`App::backup_layered`] reports as
/// [`super::BackupRefusal::TooLarge`]; any other error is returned as it is, unlabelled.
pub(super) fn restore_build_error(error: AppError) -> Result<Restorable, AppError> {
    match error {
        AppError::Store(StoreError::TooLarge { .. }) => Ok(Restorable::TooLarge(error)),
        error => Err(error),
    }
}

/// What a restore in place carries of what the app owes its protocol
/// ([`App::kept_for_protocol`]).
#[derive(Default)]
struct Carried {
    /// The store's epoch; `None` for one that didn't read, which a new epoch replaces.
    epoch: Option<state::DutyEpoch>,
    /// The counter the next duty event takes.
    next_duty: u64,
    /// The kept duty events and owed calls that read, by key, as stored.
    values: Vec<(String, serde_json::Value)>,
    /// The kept duty events left behind, their values unreadable.
    lost_duties: u64,
    /// The owed calls left behind, their values unreadable.
    lost_owed: u64,
    /// One past every local ID of an entry stored locally that a carried duty event names.
    stored_past: u64,
    /// The messages whose give-up a kept duty event that reads tells, carried or left
    /// behind for a protocol no longer registered: the store ended their delivery.
    given_up: BTreeSet<String>,
}

/// An owed call both a backup and the store restored in place hold under one key: the
/// store's value, owed to every protocol either names (`to`), in registration order
/// (`names`). The restore puts each protocol's layer back as the backup holds it, so a
/// protocol the backup names that answered the call since is owed it again, its writes
/// gone with the state it had; one only the store names is owed it still. Both values were
/// read whole, each naming registered protocols only.
fn union_owners(
    backup: &serde_json::Value,
    store: &serde_json::Value,
    names: &[String],
) -> Result<serde_json::Value, AppError> {
    let from_backup =
        serde_json::from_value::<feed::Owed>(backup.clone()).map_err(|_| corrupt())?;
    let mut owed = serde_json::from_value::<feed::Owed>(store.clone()).map_err(|_| corrupt())?;
    owed.to = names
        .iter()
        .filter(|name| owed.to.contains(name) || from_backup.to.contains(name))
        .cloned()
        .collect();
    serde_json::to_value(&owed).map_err(|_| corrupt())
}

/// A carried owed call `value`, owed to every protocol of `names`.
fn owed_to_every(
    value: &serde_json::Value,
    names: &[String],
) -> Result<serde_json::Value, AppError> {
    let mut owed = serde_json::from_value::<feed::Owed>(value.clone()).map_err(|_| corrupt())?;
    owed.to = names.to_vec();
    serde_json::to_value(&owed).map_err(|_| corrupt())
}

/// What the restored app owes its protocols, from the backup and from the store restored in
/// place: each notice and call once, to the protocols either names (Dispatch spec 8.3, 12.4
/// "Notices owed to the protocol"). It is worked out before anything is written.
struct Owed {
    /// The protocols registered, in registration order.
    names: Vec<String>,
    /// What the store restored in place holds, joined with what the backup has of the same.
    carried: Carried,
    /// The backup's owed calls, by stored key.
    from_backup: Vec<(String, serde_json::Value)>,
    /// The owed calls of the backup left behind.
    calls_left_behind: u64,
    /// The backup's notices of dropped stored entries that the store doesn't hold.
    waiting_notices: Vec<events::KeptDuty>,
    /// The backup's duty events, each for the protocols registered here.
    backup_notices: Vec<events::KeptDuty>,
    /// Those of them that the store doesn't hold.
    own_notices: Vec<events::KeptDuty>,
    /// The duty events left behind, by the backup's count and here.
    duties_left_behind: u64,
    /// The store's duty events, each read once and keyed by what it says, with its place in
    /// `carried`: a backup's copy of one of them is looked up, not searched for.
    held_duties: HashMap<String, (usize, events::KeptDuty)>,
    /// The store's duty events the backup carries too, by stored key: the backup's own, not
    /// counted as what the store adds beside it.
    shared_duties: BTreeSet<String>,
    /// The store's missed-entries calls, by stored key.
    missed: HashMap<String, MissedAgain>,
}

/// A missed-entries call the store owes, as the restore owes it again.
struct MissedAgain {
    /// The generation and `seq` it is kept under.
    place: (u64, u64),
    /// The backup's call under the same key.
    original: Option<feed::Owed>,
    /// What is owed; `None` for a call owed no more.
    again: Option<feed::Owed>,
}

impl Owed {
    /// What `backup` owes, beside what the store restored in place holds (`carried`).
    ///
    /// Every restore takes the backup's owed calls, each checked as a carried one is and
    /// keeping only the protocols registered here; one that isn't whole, or is owed to none
    /// of them, is left behind and counted. The restore replaces each protocol's local state
    /// with its layer, or with nothing, so a call the store made after the backup is owed
    /// again: its writes are gone with that state. A restore in place also carries the
    /// store's own calls; for a key both hold, the missed notices follow the layer's
    /// completed effects and each recipient's original read. Other calls keep the union of
    /// the two owner sets.
    fn new(
        backup: &AppBackup,
        mut carried: Carried,
        protocols: &ProtocolSet,
    ) -> Result<Self, AppError> {
        let (from_backup, calls_left_behind) = App::owed_of_backup(backup, protocols);
        let mut waiting_notices = Vec::new();
        for notice in &backup.waiting.notices {
            unverified::merge_notice(&mut waiting_notices, notice.clone())?;
        }
        let mut shared_duties = BTreeSet::new();
        // An identical notice keeps every outstanding owner from both snapshots.
        for (key, value) in &mut carried.values {
            if !key.starts_with(key::DUTY_PREFIX) {
                continue;
            }
            let mut held: events::KeptDuty =
                serde_json::from_value(value.clone()).map_err(|_| corrupt())?;
            if !matches!(held.duty, events::Duty::StoredEntryDropped { .. }) {
                continue;
            }
            let id = unverified::notice_id(&held.duty)?;
            if let Some(index) = waiting_notices.iter().position(|notice| {
                unverified::notice_id(&notice.duty).is_ok_and(|other| other == id)
            }) {
                let notice = waiting_notices.remove(index);
                let mut joined = vec![held];
                unverified::merge_notice(&mut joined, notice)?;
                held = joined.remove(0);
                *value = serde_json::to_value(held).map_err(|_| corrupt())?;
                shared_duties.insert(key.clone());
            }
        }
        Ok(Self {
            names: protocols.names(),
            carried,
            from_backup,
            calls_left_behind,
            waiting_notices,
            backup_notices: Vec::new(),
            own_notices: Vec::new(),
            duties_left_behind: backup.duties_left_behind,
            held_duties: HashMap::new(),
            shared_duties,
            missed: HashMap::new(),
        })
    }

    /// Match the backup's duty events with the store's, before anything is written, so what
    /// the store adds beside the backup is known wherever a write over the sizes stops the
    /// build. Each is for the protocols registered here; one for none of them is left behind,
    /// and counted.
    fn match_duties(
        &mut self,
        backup: &AppBackup,
        protocols: &ProtocolSet,
    ) -> Result<(), AppError> {
        let mut backup_notices = Vec::new();
        for kept in &backup.duties {
            let mut kept = kept.clone();
            kept.to.retain(|name| protocols.contains(name));
            if kept.to.is_empty() {
                self.duties_left_behind = self.duties_left_behind.saturating_add(1);
                continue;
            }
            kept.check_owners(protocols)?;
            backup_notices.push(kept);
        }
        for (index, (key, value)) in self.carried.values.iter().enumerate() {
            if key.starts_with(key::DUTY_PREFIX)
                && let Ok(held) = serde_json::from_value::<events::KeptDuty>(value.clone())
            {
                let said = serde_json::to_string(&held.duty).map_err(|_| corrupt())?;
                self.held_duties.entry(said).or_insert((index, held));
            }
        }
        for notice in &backup_notices {
            if !self.join_held(notice)? {
                self.own_notices.push(notice.clone());
            }
        }
        self.backup_notices = backup_notices;
        Ok(())
    }

    /// Whether the store restored in place holds the same event as `notice`: then one copy
    /// stays, owed to the owners of both, since the layers go back to the backup's, before
    /// any acknowledgement the store took since.
    fn join_held(&mut self, notice: &events::KeptDuty) -> Result<bool, AppError> {
        let said = serde_json::to_string(&notice.duty).map_err(|_| corrupt())?;
        let Some((index, held)) = self.held_duties.get_mut(&said) else {
            return Ok(false);
        };
        held.to = self
            .names
            .iter()
            .filter(|name| held.to.contains(name) || notice.to.contains(name))
            .cloned()
            .collect();
        let value = serde_json::to_value(&*held).map_err(|_| corrupt())?;
        if let Some((stored, slot)) = self.carried.values.get_mut(*index) {
            *slot = value;
            self.shared_duties.insert(stored.clone());
        }
        Ok(true)
    }

    /// Work out each missed-entries call the store owes, as the restore owes it again or not
    /// ([`App::restore_missed`]), also before anything is written: one owed no more is
    /// nothing the store adds, wherever the build stops.
    fn match_missed(&mut self, app: &App, backup: &AppBackup) -> Result<(), AppError> {
        for (stored, value) in &self.carried.values {
            let Some(rest) = stored.strip_prefix(key::OWED_PREFIX) else {
                continue;
            };
            let live: feed::Owed = serde_json::from_value(value.clone()).map_err(|_| corrupt())?;
            if !matches!(live.call, feed::OwedCall::Missed { .. }) {
                continue;
            }
            let place = live.check_place(rest)?;
            let original = self
                .in_backup(stored)
                .cloned()
                .map(serde_json::from_value::<feed::Owed>)
                .transpose()
                .map_err(|_| corrupt())?;
            let again = app.restore_missed(backup, place, original.as_ref(), &live);
            let missed = MissedAgain {
                place,
                original,
                again,
            };
            self.missed.insert(stored.clone(), missed);
        }
        Ok(())
    }

    /// The backup's owed call under the stored key `stored`.
    fn in_backup(&self, stored: &str) -> Option<&serde_json::Value> {
        self.from_backup
            .iter()
            .find_map(|(key, kept)| (key == stored).then_some(kept))
    }

    /// Write the calls owed, the backup's and then the store's, between them the store's
    /// denies that the backup doesn't hold (`held_denies`), and last how far the gaps handed
    /// to the protocols reach (Dispatch spec 8.3).
    fn write_calls(
        &self,
        app: &App,
        backup: &AppBackup,
        held_denies: &[String],
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let mut held_gap = backup
            .beyond_cursor
            .as_ref()
            .and_then(|layer| layer.held_gap);
        let current_sequence = app.state.own_doc.body().recovery_from.unwrap_or(0);
        let mut retain_gap = |generation: u64, held: Option<u64>| {
            if generation > current_sequence
                && let Some(held) = held
            {
                let previous = held_gap
                    .filter(|(sequence, _)| *sequence == current_sequence)
                    .map_or(0, |(_, seq)| seq);
                held_gap = Some((current_sequence, previous.max(held)));
            }
        };
        for (stored, value) in &self.from_backup {
            let (generation, seq) =
                feed::owed_place(stored.strip_prefix(key::OWED_PREFIX).ok_or_else(corrupt)?)?;
            let owed: feed::Owed = serde_json::from_value(value.clone()).map_err(|_| corrupt())?;
            retain_gap(generation, owed.call.held_gap(seq));
            tx.put(stored, value)?;
        }
        for id in held_denies
            .iter()
            .filter(|id| backup.peers.denies().binary_search(id).is_err())
        {
            tx.put_raw(&format!("lc/deny/{id}"), Vec::new())?;
        }
        for (stored, value) in &self.carried.values {
            if let Some(missed) = self.missed.get(stored) {
                if let Some(owed) = &missed.again {
                    retain_gap(missed.place.0, owed.call.held_gap(missed.place.1));
                    // The backup's identical call is written already.
                    if missed.original.as_ref() != Some(owed) {
                        tx.put(stored, owed)?;
                    }
                }
                continue;
            }
            match self.in_backup(stored) {
                // Written once: a key the backup carried with the same value is in.
                Some(kept) if kept == value => {}
                Some(kept) => tx.put(stored, &union_owners(kept, value, &self.names)?)?,
                // A call only the store holds, past the backup's cursor, came after
                // the backup: every layer is put back to a moment before it, so a
                // protocol that took it lost its writes with that state and is owed
                // it again. Every registered protocol is (Dispatch spec 8.3).
                None if app.owed_after(stored, backup.cursor) => {
                    tx.put(stored, &owed_to_every(value, &self.names)?)?;
                }
                None => tx.put(stored, value)?,
            }
        }
        if let Some(gap) = held_gap {
            tx.put(held_cursor::GAP_HANDED, &gap)?;
        }
        Ok(())
    }

    /// How many of the store's duty events or owed calls, by the prefix of their keys, the
    /// store adds beside the backup, which doesn't carry them itself.
    fn beside_the_backup(&self, prefix: &str) -> u64 {
        let owed_no_more = |stored: &str| {
            self.missed
                .get(stored)
                .is_some_and(|missed| missed.again.is_none())
        };
        let added = self
            .carried
            .values
            .iter()
            .filter(|(stored, _)| {
                stored.starts_with(prefix)
                    && !self.shared_duties.contains(stored)
                    && !owed_no_more(stored)
                    && self.in_backup(stored).is_none()
            })
            .count();
        u64::try_from(added).unwrap_or(u64::MAX)
    }
}

impl App {
    /// Restore from a backup (Dispatch spec 12.4) into the store, replacing whatever the store
    /// holds for the app. Nothing is asked about the device the backup came from; for one
    /// the user says is lost or stolen the host revokes the app and joins a new one instead.
    ///
    /// The host may call it again with the same backup, such as after a crash before it noted
    /// that the restore was done. When the last restore into the store was of that very backup
    /// and the app there opens and still runs, the call goes on with it as it is and restores
    /// nothing ([`App::already_restored`]): no second key is registered and nothing the app
    /// did since is lost. An app that paused, stopped on an alarm, left or is no longer
    /// current, and a store that is damaged, are restored as from any backup. To put an app
    /// that still runs back to the backup, restore it onto an empty store.
    ///
    /// The app enters reconcile mode. At its next call it takes the certificate its current
    /// `identity.json` lists, read with its own record from the directory, if the backup
    /// predates a renewal, another device's included, and registers a fresh receive key
    /// before it reads its feed, also when the backup's is still the current one. It takes
    /// the registrations made since the backup as its own, and tells the host of them once
    /// ([`AppEvent::RegisteredElsewhere`]).
    ///
    /// The host calls [`App::refresh_identity`] after the restore and before the first
    /// [`App::receive`]: only a page read once the newest `identity.json` is confirmed
    /// settles the restore's held cursor ([`App::restore_held_cursor`]).
    ///
    /// The backup's outbox goes back in with the same `msg_id` and bytes, each message owed
    /// a delivery that wasn't already held put under a restore hold
    /// ([`App::restore_held_messages`]): the protocol state the backup brings back
    /// may no longer want it, so each protocol with messages newly held is told once
    /// ([`AppEvent::MessagesHeldAtRestore`]) and, after its own read of the shared state,
    /// lifts the restore hold ([`App::release_restore_hold`]) or withdraws
    /// ([`App::withdraw_message`]) each. Restore holds are kept apart from the protocol's own
    /// holds ([`App::hold_message`], [`App::held_messages`], [`App::release_message`]).
    /// Nothing held is delivered until then. Onto the store of the same installation, that
    /// store's outbox, sent copies and give-up marks stay as they are, and each message is
    /// decided from both sides (`STATE.md`, "A restore decides on each message"): a
    /// delivery both that store and the backup still owed goes by the next flush as before;
    /// one only that store owed, such as a message queued or a re-send asked after the
    /// backup, stays and is held; one whose delivery that store ended isn't delivered, held
    /// or told again.
    /// Past [`super::SENT_RETENTION_MS`] from the backup, a delivery still owed, held or not, is
    /// given up, with [`AppEvent::DeliveryUnknown`] ([`App::backup`]).
    ///
    /// The protocols' layers ([`App::backup_layered`]) are installed with the app's own
    /// state, and with the entries and processed pairs of the same moment that the backup
    /// carries beside them, in one commit: the app checks its own state, that every scope
    /// of the certificate is a registered protocol's and each protocol runs with it
    /// ([`super::Protocol::check_own_certificate`]), that each layer names a registered protocol,
    /// and that a layered snapshot's original protocol roster matches its layers and
    /// processed owners, before any restore callback. It then has each registered
    /// protocol's [`super::Protocol::restore_layer`] check its own layer, or `None` for a newly
    /// registered protocol or a plain backup, with the backup's identity and `blind`
    /// under its naming key ([`RestoreContext`]), and give its writes, which land under its
    /// own prefix, all before it writes anything. The app keeps the names it registers
    /// (`protos`) for later loads. One commit installs every layer. If it returns
    /// [`StoreError::Unknown`], the host restores the same backup again, or loads the app
    /// ([`App::load`]) to learn whether the restore was installed. A read failure after
    /// installation leaves the layers in place.
    ///
    /// What the store holds that the app still owes its protocols stays, a layered
    /// restore's included, for the protocols it registers: the duty events not
    /// acknowledged, with their IDs, delivered again as after [`App::load`], and the
    /// protocol calls they couldn't answer, made again by the next read. One owed to none
    /// of them is left behind and counted in [`AppEvent::RestoreLeftBehind`]. Carried
    /// notices, including a refused provider-loss callback's local writes, get new IDs
    /// on a store without an epoch, which starts a fresh event epoch ([`super::EventId`]).
    /// Every restore takes the re-send
    /// and missed-entries calls the backup carries ([`App::backup`]), each checked as a
    /// carried call is and kept for the protocols it registers, one that isn't whole or is
    /// owed to none of them left behind and counted in [`AppEvent::RestoreLeftBehind`]. A
    /// call the store made after the backup is made again: the restore replaces each
    /// protocol's state with its layer, or with none, which lacks its writes. A restore in
    /// place adds the store's own re-send and missed-entries calls, the store's value winning
    /// for a key both hold. For an app holding `lists.read`, whole deny list calls with valid
    /// owners from the replaced store are dropped rather than carried, and the commit owes
    /// every protocol a deny list gap at the backup's position, whatever the backup held, told
    /// by the next read with the full list ([`super::Protocol::deny_list_gap`], Dispatch spec
    /// 8.3).
    ///
    /// # Errors
    ///
    /// [`Refusal::BackupNamingKey`] when the naming key cannot be authenticated (Dispatch spec 12.4).
    /// [`AppError::InvalidData`] for a backup that doesn't verify, for a layer of a protocol
    /// not registered, or for one its protocol refuses; [`Refusal::Usage`] for a certificate
    /// holding a scope root no registered protocol owns; [`Refusal::Certificate`] for one a
    /// protocol refuses; [`Refusal::CarriedTooLarge`] for a restore in place whose backup fits one
    /// commit on its own, built onto an empty store, but not with what the store holds of the
    /// earlier installation beside it;
    /// [`Refusal::Usage`] for an app that publishes its record without a Homeserver writer
    /// ([`AppEnv::homeserver_writer`]); a store failure, writes over the store's sizes
    /// included. Validation and size refusals leave the store as it was.
    pub async fn restore(
        env: AppEnv,
        protocols: impl Into<ProtocolSet>,
        config: AppConfig,
        backup: &AppBackup,
    ) -> Result<App, AppError> {
        Box::pin(async move {
            let protocols: ProtocolSet = protocols.into();
            protocols.validate()?;
            let source = backup.hash()?;
            let app_id = backup.meta.app_id;
            match Self::restored_before(&env, &protocols, &config, app_id, source).await? {
                Some(app) => Ok(app),
                None => Self::restore_now(env, protocols, config, backup, source).await,
            }
        })
        .await
    }

    /// The app its store holds, when the last restore into it was of the very backup `source`
    /// names, it opens and it still runs: restoring that backup again has nothing to do
    /// (Dispatch spec 12.4). `None` when there is something to restore: another backup or
    /// none was restored last, the app stopped, for which the user restores it on purpose,
    /// or the store is damaged, which the restore repairs as far as it can.
    ///
    /// # Errors
    ///
    /// A store that can't be used now, over which nothing is restored.
    async fn restored_before(
        env: &AppEnv,
        protocols: &ProtocolSet,
        config: &AppConfig,
        app_id: [u8; 16],
        source: [u8; 32],
    ) -> Result<Option<App>, AppError> {
        let reader = Reader {
            ns: client_namespace(&app_id),
            store: env.store.clone(),
        };
        let opened = async {
            let last = reader.get::<String>(key::RESTORED_FROM).await?;
            if last != Some(pubky_dispatch_core::enc::b64(&source)) {
                return Ok(None);
            }
            // Read before the load, whose upkeep may write.
            for stopped in [key::PAUSE, key::ALARM, key::LEAVE, provider::keys::GONE] {
                if reader.exists(stopped).await? {
                    return Ok(None);
                }
            }
            // A load reads only part of the store. What it leaves unread and damaged could
            // fail every read of the feed, so it is found here and the restore repairs it:
            // the owed calls as each read takes them, one owed to a protocol not registered
            // here included, which the restore leaves out, and what is kept of the histories.
            Self::owed_calls_in(&reader, protocols).await?;
            let kept = Self::kept_for_protocol(&reader, protocols, false).await?;
            if kept.is_none_or(|kept| kept.lost_duties > 0)
                || !reader.reads_whole().await?
                || !history::unreadable_rows(&reader).await?.is_empty()
            {
                return Ok(None);
            }
            let mut app =
                Self::load(env.clone(), protocols.clone(), config.clone(), app_id).await?;
            app.already_restored = true;
            Ok(Some(app))
        }
        .await;
        match opened {
            Err(AppError::Store(error))
                if !matches!(error, StoreError::Corrupt | StoreError::TooLarge { .. }) =>
            {
                Err(AppError::Store(error))
            }
            // It doesn't open: the restore replaces it, or says why it can't.
            Err(_) => Ok(None),
            opened => opened,
        }
    }

    /// [`App::restore`] of the backup `source` names, whatever the store holds.
    async fn restore_now(
        env: AppEnv,
        protocols: ProtocolSet,
        config: AppConfig,
        backup: &AppBackup,
        source: [u8; 32],
    ) -> Result<App, AppError> {
        Box::pin(async move {
            let again = (env.clone(), protocols.clone(), config.clone());
            let restorable = match Self::restore_commit(
                env.clone(),
                protocols.clone(),
                config.clone(),
                backup,
                LayerCheck::Install(source),
            )
            .await?
            {
                Restorable::NeedsNamingPart {
                    cert,
                    accepted_cert,
                    own_doc,
                } => {
                    let renewals: Vec<_> = accepted_cert.into_iter().map(|c| *c).collect();
                    let part = backup
                        .fetch_naming_part(&env, &protocols, &cert, &renewals, &own_doc)
                        .await?;
                    let mut authenticated = backup.clone();
                    authenticated.naming_part = Some(part);
                    Self::restore_commit(
                        env,
                        protocols,
                        config,
                        &authenticated,
                        LayerCheck::Install(source),
                    )
                    .await?
                }
                restorable => restorable,
            };
            match restorable {
                Restorable::Ready(mut app, mut tx, marks) => {
                    let duties = tx.take_duties();
                    let (app, marks) = match tx.commit(&app.env.store).await {
                        Ok(()) => {
                            duties.apply_without_reports(&mut app.state.next_duty, &mut app.events);
                            (app, marks)
                        }
                        // Out of space with the marks: the restore is taken once more without
                        // them, as it was before backups carried marks, the marks then
                        // incomplete (Dispatch spec 12.4).
                        Err(AppError::Store(StoreError::Full)) if !backup.seen_marks.is_empty() => {
                            let mut without = backup.clone();
                            without.naming_part = Some(app.state.naming_part.clone());
                            without.seen_marks.clear();
                            without.seen_marks_incomplete = true;
                            let (env, protocols, config) = again;
                            let Restorable::Ready(mut app, mut tx, marks) = Self::restore_commit(
                                env,
                                protocols,
                                config,
                                &without,
                                LayerCheck::Install(source),
                            )
                            .await?
                            else {
                                return Err(AppError::Store(StoreError::Full));
                            };
                            let duties = tx.take_duties();
                            tx.commit(&app.env.store).await?;
                            duties.apply_without_reports(&mut app.state.next_duty, &mut app.events);
                            (app, marks)
                        }
                        Err(error) => return Err(error),
                    };
                    Box::pin(finish_restored(*app, marks)).await
                }
                Restorable::TooLarge(error) => Err(error),
                Restorable::CarriedTooLarge {
                    duty_events,
                    owed_calls,
                } => Err(Refusal::CarriedTooLarge {
                    duty_events,
                    owed_calls,
                }
                .into()),
                Restorable::NeedsNamingPart { .. } => Err(Refusal::BackupNamingKey.into()),
            }
        })
        .await
    }

    /// Restore the app in place from what its own store holds (Dispatch spec 12.4), called
    /// instead of [`App::load`] by a host that knows the store itself went back to an earlier
    /// state, such as a server's older database or a device image put back, and that no other
    /// copy of the app still runs. What the app did after that state looks to it like
    /// another copy's work, so a load would pause it; this ends a pause too.
    ///
    /// It takes [`App::backup_layered`] of the store, every protocol's layer included, and
    /// restores it as [`App::restore`] does, in one commit. A crash before that commit loses
    /// nothing: call it again. After it the app does what it does after any restore: it
    /// registers a key of its own at its next read and is in reconcile mode.
    ///
    /// # Errors
    ///
    /// As [`App::load`], [`App::backup_layered`] and [`App::restore`]. The store then holds
    /// the app as it was, with at most the upkeep a load and a backup commit for themselves.
    pub async fn restore_from_store(
        env: AppEnv,
        protocols: impl Into<ProtocolSet>,
        config: AppConfig,
        app_id: [u8; 16],
    ) -> Result<App, AppError> {
        let protocols: ProtocolSet = protocols.into();
        Box::pin(async move {
            let mut app =
                Self::load(env.clone(), protocols.clone(), config.clone(), app_id).await?;
            let mut backup = app.layered_backup_of_store().await?;
            // The restored app meets the registration the store paused on again, and tells it.
            if let Some(pause) = app.pause() {
                backup.duties.retain(|kept| {
                    !matches!(kept.duty, events::Duty::RegisteredElsewhere { n, .. } if n == pause.n)
                });
            }
            drop(app);
            let source = backup.hash()?;
            Self::restore_now(env, protocols, config, &backup, source).await
        })
        .await
    }

    /// The app a backup restores and the one commit that installs it, checked and built
    /// within the store's sizes; nothing is written.
    pub(super) async fn restore_commit(
        mut env: AppEnv,
        protocols: ProtocolSet,
        config: AppConfig,
        backup: &AppBackup,
        layer_check: LayerCheck,
    ) -> Result<Restorable, AppError> {
        Box::pin(async move {
            let clock = env.observe_clock();
            // As at a join and a load: an app that publishes needs its writer.
            own_record::check_publisher(&env, &config)?;
            // An install too large for its one commit is told apart by the same backup built
            // onto an empty store, which carries nothing of an earlier installation.
            let alone = layer_check
                .installs()
                .then(|| (on_empty_store(&env), protocols.clone(), config.clone()));
            let meta = backup.meta.clone();
            let mut own = own_parts(backup)?;
            let ns = client_namespace(&meta.app_id);
            // A restore in place keeps the store's event epoch and counter, and what the store
            // holds of what the app still owes its protocol: the duty events not
            // acknowledged and the calls the protocol couldn't answer. A store with no epoch,
            // on another device or wiped, starts a new epoch at the first counter. A store
            // that can't be read fails the restore (`STATE.md`, "What the app owes its
            // protocol").
            // A backup's own check is given an empty store ([`on_empty_store`]): a backup
            // must install on a new device, its carried duty events and all (Dispatch spec
            // 12.4). What a store would carry beside it in place is that restore's own
            // refusal ([`Refusal::CarriedTooLarge`]).
            let old = Reader {
                ns: ns.clone(),
                store: env.store.clone(),
            };
            let Installation { live, naming_part } =
                installation(&old, backup, &own, layer_check).await?;
            let Some(naming_part) = naming_part else {
                return Ok(Restorable::NeedsNamingPart {
                    cert: Box::new(own.cert),
                    accepted_cert: own.accepted_cert.map(Box::new),
                    own_doc: Box::new(own.own_doc),
                });
            };
            let in_place = live.is_some();
            check_recovery(backup, &own, &protocols)?;
            let position = position(backup, &own.cert, env.clock.as_ref())?;
            let (layers, edits) = layers_and_edits(backup, &own.cert, &protocols)?;
            let historical = own.historical.take();
            let mut newer = Box::pin(from_the_store(
                &old, in_place, backup, &own, historical, edits, &protocols,
            ))
            .await?;
            let previous = in_place.then_some(&old);
            let local_identity = if let Some(reader) = previous {
                identity::held_copy(reader, &meta.identity).await?
            } else {
                None
            };
            let authority = local_identity
                .as_ref()
                .map(|(doc, _)| doc)
                .filter(|doc| doc.version() > own.own_doc.version())
                .unwrap_or(&own.own_doc);
            let deletions = deletions(previous, backup, authority, &protocols).await?;
            let health = previous_health(&old, live.as_ref(), &meta).await?;
            let withdrawn = Box::pin(put_backs(
                previous, backup, &own.cert, &protocols, &layers, deletions,
            ))
            .await?;
            let carried = Self::kept_for_protocol(
                &old,
                &protocols,
                own.cert.has_permission(Permission::ListsRead),
            )
            .await?
            .unwrap_or_default();
            let layer_writes = layer_writes(
                backup,
                &own.cert,
                &protocols,
                &layers,
                previous.filter(|_| layer_check.installs()),
                layer_check,
            )?;
            let entries = entries(backup)?;
            let mut state = Box::pin(restored_state(
                backup,
                &old,
                env.clock.as_ref(),
                &own,
                StateParts {
                    naming_part,
                    position,
                    record: newer.record.take(),
                    cert_refused: newer.cert_refused.clone(),
                    deletions: withdrawn.deletions,
                    receipts: withdrawn.receipts,
                    put_backs: withdrawn.put_backs,
                    seen: entries.seen,
                    parked: entries.parked,
                    health,
                },
            ))
            .await?;
            let mut owed = Owed::new(backup, carried, &protocols)?;
            let store =
                StoreKeeps::read(&old, in_place, &meta, &own.cert, env.clock.as_ref()).await?;
            set_next_ids(&mut state, &old, backup, &owed.carried).await?;
            let mut client = Self::client_for(&env, &meta, &backup.keys, &own.cert)?;
            client.follow_own_reads(meta.generation, state.health.notice(), None);
            display::restore(&client, &state)?;
            let mut app = App::from_parts(
                MadeBy::Restore,
                AppParts {
                    env,
                    clock,
                    protocols,
                    config,
                    ns,
                    state,
                    client,
                },
            );
            owed.match_duties(backup, &app.protocols)?;
            owed.match_missed(&app, backup)?;
            // Only the installation itself takes the store's denies: a backup's own checks build
            // its restore onto an empty store.
            let held_denies = match previous.filter(|_| layer_check.installs()) {
                Some(old) => held_denies(old).await?,
                None => Vec::new(),
            };
            let mut tx = Tx::new(&app.ns);
            let writes = Writes {
                backup,
                previous,
                source: layer_check.source(),
                newer,
                skipped: withdrawn.skipped.len() as u64,
                skipped_holds: withdrawn.skipped_holds,
                store,
                processed: entries.processed,
                layer_writes,
                held_denies,
            };
            let built = Box::pin(write(&mut app, &mut tx, &mut owed, writes)).await;
            match built {
                Ok(marks) => Ok(Restorable::Ready(Box::new(app), tx, marks)),
                Err(error @ AppError::Store(StoreError::TooLarge { .. })) => {
                    too_large(error, alone, backup, &app.state.naming_part, &owed).await
                }
                Err(error) => restore_build_error(error),
            }
        })
        .await
    }

    /// Put a backup's outbox back, in the restore's commit `tx` (Dispatch spec 11, 12.4): for
    /// each message the backup carries or the store a restore in place replaces (`live`)
    /// queues, what [`send::restored`] decides from what each holds of it and from whether
    /// its give-up was told: by a duty event the backup carries or the store still owes
    /// (`told`), or by the store's own mark. The record each decision leaves is
    /// [`send::Restored::record`]. A fresh restore holds nothing of any message, so every
    /// record of the backup goes back, held where a delivery is owed.
    ///
    /// In place the store's outbox, sent copies and give-up marks stay as they are
    /// ([`send::KEPT_IN_PLACE`]), so a record that stands costs the commit nothing, and what
    /// the world saw of a message is never undone. A record of the backup that goes back
    /// owed a delivery gets its replay deadline ([`send::OutboxItem::replay_until`]) from the
    /// backup's verified service time, or its device time without one, less the clock
    /// tolerance, and never later than either copy's own. A delivery newly held here that
    /// neither the backup (`AppBackup::held_messages`, `AppBackup::restore_held_messages`)
    /// nor the store (`store_held`, `store_restore_held`) held already gets a restore hold
    /// (kept apart from [`App::hold_message`]) and is named for its protocols, each told once
    /// ([`AppEvent::MessagesHeldAtRestore`]); the store's and backup's own holds stay as they
    /// were for the deliveries still owed. The messages the backup left out, with nothing of
    /// them in `live`, are told to the protocol, in the same commit.
    fn reinstall_outbox(
        &mut self,
        backup: &AppBackup,
        told: &BTreeSet<String>,
        live: &send::LiveOutbox,
        store_held: &BTreeSet<String>,
        store_restore_held: &BTreeSet<String>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let baseline = backup
            .taken_service_ms
            .unwrap_or(backup.taken_ms)
            .saturating_sub(CLOCK_TOLERANCE_MS);
        // Each give-up the backup tells stays one, so neither `queue_stored` nor a re-send
        // after a loss delivers the message again; the store's own marks stay in place.
        for msg_id in told {
            send::note_given_up(tx, msg_id, self.now())?;
        }
        live.repair(tx, self.now())?;
        // The record the restore decides on for a message is the last the backup lists.
        let carried: BTreeMap<&str, &send::OutboxItem> = backup
            .outbox
            .iter()
            .map(|item| (item.msg_id(), item))
            .collect();
        let mut messages: Vec<(&str, Option<&send::OutboxItem>)> = carried
            .iter()
            .map(|(msg_id, item)| (*msg_id, Some(*item)))
            .collect();
        messages.extend(
            live.items()
                .into_iter()
                .filter(|item| !carried.contains_key(item.msg_id()))
                .map(|item| (item.msg_id(), None)),
        );
        // The deliveries owed once restored, and those newly held by this restore per protocol.
        let mut owed = BTreeSet::new();
        let mut restore_held: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (msg_id, carried) in messages {
            let newest = live.item(msg_id);
            let backup_copy = carried.map_or(send::BackupCopy::Nothing, |item| item.backup_copy());
            // A give-up the backup's duty events tell, one the store still owes, or the
            // store's own mark of one: told once, it is never undone.
            let told = told.contains(msg_id) || live.gave_up(msg_id);
            let decision = send::restored(live.copy(msg_id), backup_copy, told);
            let rewrite = decision.record(newest, carried, baseline);
            // The message's record once restored.
            let record = match &rewrite {
                send::Rewrite::Leave => newest,
                send::Rewrite::Put(item) => Some(&**item),
                send::Rewrite::Delete => None,
            };
            if let Some(record) = record.filter(|record| record.delivery_pending()) {
                owed.insert(msg_id);
                // One the store or the backup held already (host hold or restore hold) stays
                // held with their other holds, below, and isn't named again.
                let already_held = store_held.contains(msg_id)
                    || store_restore_held.contains(msg_id)
                    || backup.held_messages.iter().any(|h| h == msg_id)
                    || backup.restore_held_messages.iter().any(|h| h == msg_id);
                if decision.holds() && !already_held {
                    self.note_restore_held(record, &mut restore_held);
                    send::put_restore_hold(tx, msg_id)?;
                }
            }
            match rewrite {
                send::Rewrite::Leave => {}
                send::Rewrite::Put(item) => send::put_outbox_item(tx, &item)?,
                send::Rewrite::Delete => send::delete_outbox_item(tx, msg_id)?,
            }
        }
        // A record of the store the restored app doesn't sign for went with the repair
        // above: its protocol is told what ended with it, unless the backup carries the
        // message, whose record then says what becomes of it.
        for item in live.refused() {
            if !carried.contains_key(item.msg_id()) {
                let to = self.owners_of_kind(item.kind());
                if let Some(duty) = item.drop_duty() {
                    self.keep_duty_for(tx, to, duty)?;
                }
            }
        }
        for rest in &backup.held_counterparties {
            let pubky = pubky_dispatch_core::enc::unb64_array::<32>(rest)
                .map_err(|_| AppError::InvalidData("a backup's held counterparty".into()))?;
            send::put_hold(tx, &pubky)?;
        }
        // The store's host holds and restore holds of the deliveries still owed: each hold
        // lasts as long as its delivery, and the restore's wipe took the marks.
        for msg_id in store_held {
            if owed.contains(msg_id.as_str()) {
                send::put_message_hold(tx, msg_id)?;
            }
        }
        for msg_id in store_restore_held {
            if owed.contains(msg_id.as_str()) {
                send::put_restore_hold(tx, msg_id)?;
            }
        }
        // Each held message is one of the outbox the backup carries, its delivery owed, named at
        // most once: no writer carries the hold of another.
        let mut seen_held = BTreeSet::new();
        for msg_id in &backup.held_messages {
            // A message the backup left out past its budget isn't one it carries.
            if !seen_held.insert(msg_id.as_str())
                || !carried
                    .get(msg_id.as_str())
                    .is_some_and(|item| item.delivery_pending())
                || backup
                    .outbox_left_out
                    .iter()
                    .any(|(left, _)| left == msg_id)
            {
                return Err(AppError::InvalidData(
                    "a backup's held message isn't one of its outbox owed a delivery".into(),
                ));
            }
            if owed.contains(msg_id.as_str()) && !store_held.contains(msg_id) {
                send::put_message_hold(tx, msg_id)?;
            }
        }
        let mut seen_restore_held = BTreeSet::new();
        for msg_id in &backup.restore_held_messages {
            if !seen_restore_held.insert(msg_id.as_str())
                || !carried
                    .get(msg_id.as_str())
                    .is_some_and(|item| item.delivery_pending())
                || backup
                    .outbox_left_out
                    .iter()
                    .any(|(left, _)| left == msg_id)
            {
                return Err(AppError::InvalidData(
                    "a backup's restore-held message isn't one of its outbox owed a delivery"
                        .into(),
                ));
            }
            if owed.contains(msg_id.as_str()) && !store_restore_held.contains(msg_id) {
                send::put_restore_hold(tx, msg_id)?;
            }
        }
        // The device the backup came from still holds each message it left out, and may
        // deliver it: only one it had accepted is known delivered (Dispatch spec 11). One the
        // store holds anything of goes by that, above.
        for (msg_id, resend) in &backup.outbox_left_out {
            if told.contains(msg_id) || live.knows(msg_id) {
                continue;
            }
            let msg_id = msg_id.clone();
            let duty = if *resend {
                events::Duty::MessageUndelivered {
                    msg_id,
                    resend: true,
                }
            } else {
                events::Duty::DeliveryUnknown { msg_id }
            };
            self.keep_duty(tx, duty)?;
        }
        for (protocol, msg_ids) in restore_held {
            self.keep_duty_for(
                tx,
                vec![protocol.clone()],
                events::Duty::MessagesHeldAtRestore {
                    protocol,
                    msg_ids: msg_ids.into_iter().collect(),
                },
            )?;
        }
        Ok(())
    }

    /// Record `item`'s `msg_id` as newly held by this restore for each protocol its kind's
    /// events go to.
    fn note_restore_held(
        &self,
        item: &send::OutboxItem,
        held: &mut BTreeMap<String, BTreeSet<String>>,
    ) {
        for owner in self.owners_of_kind(item.kind()) {
            held.entry(owner)
                .or_default()
                .insert(item.msg_id().to_owned());
        }
    }

    /// What a restore in place carries across. `None` for a store that holds no epoch. A
    /// failed store read is the error: the restore can be tried again. A value that reads
    /// but doesn't decode is left behind and counted; a damaged epoch or counter starts a
    /// new epoch, since the kept counters may then be below IDs the host acknowledged.
    async fn kept_for_protocol(
        reader: &Reader,
        protocols: &ProtocolSet,
        lists_read: bool,
    ) -> Result<Option<Carried>, AppError> {
        let Some(epoch) = reader.get_raw(key::DUTY_EPOCH.as_bytes()).await? else {
            return Ok(None);
        };
        let epoch = state::decode::<state::DutyEpoch>(&epoch).ok();
        let counter = match reader.get_raw(key::DUTY_NEXT.as_bytes()).await? {
            None => Some(FIRST_DUTY),
            Some(bytes) => state::decode::<u64>(&bytes).ok(),
        };
        let mut carried = Carried::default();
        let mut past_kept = FIRST_DUTY;
        for (rest, bytes) in reader.scan_raw(key::DUTY_PREFIX).await? {
            let read = state::parse_num(&rest).and_then(|n| {
                let kept = state::decode::<events::KeptDuty>(&bytes)?;
                Ok((n, kept))
            });
            match read {
                Ok((n, mut kept)) => {
                    if matches!(kept.duty, events::Duty::StoredEntryDropped { .. }) {
                        unverified::notice_id(&kept.duty)?;
                    }
                    past_kept = past_kept.max(n.checked_add(1).ok_or_else(corrupt)?);
                    if let Some(msg_id) = kept.duty.given_up() {
                        carried.given_up.insert(msg_id.to_owned());
                    }
                    if let Some(id) = kept.duty.stored_id() {
                        carried.stored_past = carried.stored_past.max(id.saturating_add(1));
                    }
                    // The restore tells every record edit it holds aside itself, the store's
                    // too: what the store told of them before isn't kept beside that. Nor is
                    // the notice of another copy's registration: one from after the backup the
                    // restored app meets again and tells, and one from before it the backup
                    // carries.
                    if matches!(
                        kept.duty,
                        events::Duty::RecordEditsHeld { .. }
                            | events::Duty::RegisteredElsewhere { .. }
                    ) {
                        continue;
                    }
                    // An event goes on only for the protocols registered here; one for none
                    // of them is left behind, and counted.
                    kept.to.retain(|name| protocols.contains(name));
                    if kept.to.is_empty() {
                        carried.lost_duties = carried.lost_duties.saturating_add(1);
                        continue;
                    }
                    kept.check_owners(protocols)?;
                    let value = serde_json::to_value(&kept).map_err(|_| corrupt())?;
                    carried
                        .values
                        .push((format!("{}{rest}", key::DUTY_PREFIX), value));
                }
                Err(error) if unverified::waiting_record(&bytes) => return Err(error),
                Err(_) => carried.lost_duties = carried.lost_duties.saturating_add(1),
            }
        }
        for (rest, bytes) in reader.scan_raw(key::OWED_PREFIX).await? {
            // Carried only when whole, as the queue reads it: a key that names a feed
            // position, and a change not checked yet that keeps its own operation. One that
            // isn't would fail every read of the restored store; it is counted as left
            // behind instead, so the restore repairs the store.
            // Each keeps only the protocols registered here; one owed to none of them is
            // left behind, and counted.
            let read = feed::owed_place(&rest)
                .and_then(|_| state::decode::<feed::Owed>(&bytes))
                .and_then(|owed| {
                    owed.check_place(&rest)?;
                    owed.call.kept_op_body().map(|_| owed)
                });
            match read {
                Ok(mut owed) => {
                    owed.to.retain(|name| protocols.contains(name));
                    owed.call.retain_owners(&owed.to);
                    if owed.check_owners(protocols).is_err() {
                        carried.lost_owed = carried.lost_owed.saturating_add(1);
                        continue;
                    }
                    // When the app holds `lists.read`, restore owes a fresh deny list gap at
                    // the backup's position and the feed hands over every change after it
                    // (Dispatch spec 8.3). Whole deny calls with valid owners are dropped
                    // rather than carried (not counted as lost); corrupt rows and invalid
                    // owner lists fail above and still count as lost. Without `lists.read`,
                    // restore writes no gap so valid deny calls stay carried for copy-only
                    // updates.
                    if lists_read && owed.call.is_deny() {
                        continue;
                    }
                    let value = serde_json::to_value(&owed).map_err(|_| corrupt())?;
                    carried
                        .values
                        .push((format!("{}{rest}", key::OWED_PREFIX), value));
                }
                Err(_) => carried.lost_owed = carried.lost_owed.saturating_add(1),
            }
        }
        match (epoch, counter) {
            (Some(epoch), Some(counter)) => {
                carried.epoch = Some(epoch);
                carried.next_duty = counter.max(past_kept);
            }
            _ => carried.next_duty = past_kept,
        }
        Ok(Some(carried))
    }

    /// A missed call follows the installed layer. A live call supplies the original
    /// observation for an owner whose installed state has yet to see the occurrence.
    fn restore_missed(
        &self,
        backup: &AppBackup,
        place: (u64, u64),
        original: Option<&feed::Owed>,
        live: &feed::Owed,
    ) -> Option<feed::Owed> {
        let (generation, seq) = place;
        let after_cursor = self.feed_order(generation, seq)
            > self.feed_order(backup.cursor.generation, backup.cursor.seq);
        let gap = live.call.held_gap(seq);
        let sequence = self.state.own_doc.body().recovery_from.unwrap_or(0);
        let seen = |layer: &BeyondCursor| match gap {
            Some(held) => layer.held_gap.is_some_and(|(s, last)| {
                s == sequence && self.current_sequence(generation) && last >= held
            }),
            None => {
                !after_cursor
                    || (generation == backup.cursor.generation && layer.missed.contains(&seq))
            }
        };
        let mut reads = Vec::new();
        for name in self.protocols.names() {
            if let Some(from_backup) = original.filter(|owed| owed.to.contains(&name)) {
                reads.push((name.clone(), from_backup.call.missed_for(&name)?.clone()));
                continue;
            }
            let installed = backup
                .beyond_cursor
                .as_ref()
                .filter(|layer| layer.protocols.contains(&name));
            if installed.is_some_and(|layer| original.is_some() || seen(layer)) {
                continue;
            }
            let later =
                original.is_none() && (after_cursor || (gap.is_some() && installed.is_some()));
            if live.to.contains(&name) || later {
                reads.push((name.clone(), live.call.missed_for(&name)?.clone()));
            }
        }
        feed::Owed::missed_owners(reads)
    }

    /// The owed calls a backup carries, by stored key, each whole as a carried one must be
    /// and owed only to the protocols registered here ([`App::kept_for_protocol`]), and how
    /// many are left behind: those that aren't whole, those owed to none of them, and a
    /// deny list change, which no backup carries (the restore's own gap covers it), so one
    /// there isn't a backup's whole.
    fn owed_of_backup(
        backup: &AppBackup,
        protocols: &ProtocolSet,
    ) -> (Vec<(String, serde_json::Value)>, u64) {
        let mut whole = Vec::new();
        let mut lost = 0u64;
        for (rest, value) in &backup.owed {
            let read = feed::owed_place(rest).and_then(|_| {
                serde_json::from_value::<feed::Owed>(value.clone()).map_err(|_| corrupt())
            });
            let mut owed = match read {
                Ok(owed)
                    if matches!(
                        owed.call,
                        feed::OwedCall::Resend { .. } | feed::OwedCall::Missed { .. }
                    ) =>
                {
                    owed
                }
                _ => {
                    lost = lost.saturating_add(1);
                    continue;
                }
            };
            if owed.check_place(rest).is_err() {
                lost = lost.saturating_add(1);
                continue;
            }
            owed.to.retain(|name| protocols.contains(name));
            owed.call.retain_owners(&owed.to);
            if owed.check_owners(protocols).is_err() {
                lost = lost.saturating_add(1);
                continue;
            }
            match serde_json::to_value(&owed) {
                Ok(value) => whole.push((format!("{}{rest}", key::OWED_PREFIX), value)),
                Err(_) => lost = lost.saturating_add(1),
            }
        }
        (whole, lost)
    }

    /// The local ID the store's next entry stored locally would take, for a restore in
    /// place: its counter (`parkid`) and, past it, every `parked/` and `sretry/` key it
    /// holds. A counter that doesn't read, from a store that was damaged or of another
    /// schema, gives way to those keys rather than to the first ID.
    async fn stored_next_of(reader: &Reader) -> Result<u64, AppError> {
        let counter = match reader.get_raw(key::STORED_NEXT.as_bytes()).await? {
            Some(bytes) => state::decode::<u64>(&bytes).ok(),
            None => None,
        };
        let mut next = counter.unwrap_or(FIRST_STORED_ID);
        for prefix in ["parked/", "sretry/"] {
            for (rest, _) in reader.scan_raw(prefix).await? {
                if let Ok(id) = state::parse_num(&rest) {
                    next = next.max(id.saturating_add(1));
                }
            }
        }
        Ok(next)
    }
}

fn invalid(why: &str) -> AppError {
    AppError::InvalidData(format!("the backup: {why}"))
}

/// What a backup says the app itself is, verified ([`own_parts`]).
struct OwnParts {
    cert: AppCert,
    /// The certificate with `claims.write` that `cert` replaced, for the claims written under
    /// it.
    historical: Option<AppCert>,
    /// The record the restore installs.
    record: AppRecord,
    /// The certificate of the newest record the Dispatch accepted.
    accepted_cert: Option<AppCert>,
    own_doc: IdentityDoc,
}

/// Check what the backup says the app itself is, before the store is read: its certificates,
/// records and `identity.json` verify and are its keys', and its outbox and duty events are
/// ones a backup carries (Dispatch spec 12.4).
fn own_parts(backup: &AppBackup) -> Result<OwnParts, AppError> {
    let meta = &backup.meta;
    let cert = AppCert::verify(&backup.cert, &meta.identity)
        .map_err(|_| invalid("its certificate doesn't verify"))?;
    if cert.app_id() != meta.app_id
        || cert.signing_key() != backup.keys.signing_public()
        || cert.bundle_key() != backup.keys.bundle_public()
    {
        return Err(invalid("its certificate isn't its keys'"));
    }
    let historical = match &backup.cert_evidence {
        Some(signed) => {
            let historical = AppCert::verify(signed, &meta.identity)
                .map_err(|_| invalid("its historical certificate doesn't verify"))?;
            if historical.app_id() != meta.app_id
                || historical.signing_key() != backup.keys.signing_public()
                || historical.bundle_key() != backup.keys.bundle_public()
                || !historical.has_permission(Permission::ClaimsWrite)
            {
                return Err(invalid(
                    "its historical certificate isn't its keys' claims.write certificate",
                ));
            }
            Some(historical)
        }
        None => None,
    };
    check_outbox(backup, &cert)?;
    check_duties(backup)?;
    // The app record the restore installs carries that very certificate, so what the
    // protocol checks below is all that is installed: the app writes the two
    // together, at a join and when it takes a certificate, so they never differ in a
    // backup it took.
    let record = AppRecord::verify(&backup.record, &meta.identity)
        .map_err(|_| invalid("its app record doesn't verify"))?;
    if record.cert().hash() != cert.hash() {
        return Err(invalid("its app record carries another certificate"));
    }
    // The newest record the Dispatch accepted is the app's own, signed with its key.
    let accepted_cert = if let Some(accepted) = &backup.accepted {
        let accepted = AppRecord::verify(accepted, &meta.identity)
            .map_err(|_| invalid("its accepted app record doesn't verify"))?;
        if accepted.cert().app_id() != meta.app_id
            || accepted.cert().signing_key() != backup.keys.signing_public()
        {
            return Err(invalid("its accepted app record isn't its keys'"));
        }
        Some(accepted.cert().clone())
    } else {
        None
    };
    let own_doc = IdentityDoc::verify(&backup.own_doc, &meta.identity)
        .map_err(|_| invalid("its identity.json doesn't verify"))?;
    Ok(OwnParts {
        cert,
        historical,
        record,
        accepted_cert,
        own_doc,
    })
}

/// Check the backup's outbox: each message once, the app's own, with a replay deadline once it
/// was tried, and none of those it left out (Dispatch spec 11).
fn check_outbox(backup: &AppBackup, cert: &AppCert) -> Result<(), AppError> {
    let meta = &backup.meta;
    let mut carried_ids = BTreeSet::new();
    for item in &backup.outbox {
        if !carried_ids.insert(item.msg_id()) || !item.is_own(meta, cert) {
            return Err(invalid(
                "its outbox identity or signed message is inconsistent",
            ));
        }
        if !item.has_valid_deadline() {
            return Err(invalid(
                "its attempted outbox item is missing a replay deadline",
            ));
        }
    }
    let mut omitted_ids = BTreeSet::new();
    for (msg_id, _) in &backup.outbox_left_out {
        if carried_ids.contains(msg_id.as_str()) || !omitted_ids.insert(msg_id) {
            return Err(invalid(
                "its outbox identities are both carried and omitted or repeated",
            ));
        }
    }
    Ok(())
}

/// Check the duty events the backup carries (Dispatch spec 12.4 "Notices owed to the
/// protocol").
fn check_duties(backup: &AppBackup) -> Result<(), AppError> {
    // Each duty it carries is one a backup carries, for owners named once each, and a
    // message it gives up isn't one it left out, which the restore tells instead. A
    // give-up told twice is no fault: delivery is at least once.
    for kept in &backup.duties {
        if !kept.duty.backup_carries() {
            return Err(invalid("it carries a duty event of the installation's own"));
        }
        let mut owners = BTreeSet::new();
        if kept.to.is_empty() || !kept.to.iter().all(|name| owners.insert(name)) {
            return Err(invalid(
                "a duty event it carries names no owner, or one twice",
            ));
        }
        // The restore gives out no local ID a carried duty names: the last ID has
        // none past it.
        if kept.duty.stored_id() == Some(u64::MAX) {
            return Err(invalid("a duty event it carries names the last local ID"));
        }
        if let Some(msg_id) = kept.duty.given_up()
            && backup
                .outbox_left_out
                .iter()
                .any(|(left, _)| left == msg_id)
        {
            return Err(invalid("a message it gives up is also one it left out"));
        }
        if let events::Duty::MessagesHeldAtRestore { protocol, msg_ids } = &kept.duty
            && (protocol.is_empty()
                || msg_ids.is_empty()
                || msg_ids.iter().any(String::is_empty)
                || !msg_ids.windows(2).all(|pair| pair[0] < pair[1]))
        {
            return Err(invalid(
                "a restored-holds duty event it carries has invalid or unsorted msg_ids",
            ));
        }
    }
    Ok(())
}

/// The installation a restore replaces, and whose naming key it goes on with
/// ([`installation`]).
struct Installation {
    /// The app the store holds: with one, the restore is in place.
    live: Option<Meta>,
    /// The signed bundle part that shows the naming key is the identity's; `None` when the
    /// restore has to fetch it first.
    naming_part: Option<KeyBundle>,
}

/// Decide whether the restore is in place, and authenticate the backup's naming key, before
/// any part of the backup is installed (Dispatch spec 3.5, 12.4 step 1): against the key the
/// store holds, or else by the signed part the backup carries. Only a restore that installs
/// may go without one, to fetch it.
async fn installation(
    old: &Reader,
    backup: &AppBackup,
    own: &OwnParts,
    check: LayerCheck,
) -> Result<Installation, AppError> {
    let meta = &backup.meta;
    let live = old.get::<Meta>(key::META).await?;
    if live
        .as_ref()
        .is_some_and(|m| m.identity != meta.identity || m.app_id != meta.app_id)
    {
        return Err(Refusal::BackupNamingKey.into());
    }
    // A leave deletes the naming key with the others (Dispatch spec 12.3): over a store
    // that holds none, the backup's is verified as on a fresh one.
    let naming_part = if let Some(installed) = old.get::<NamingKey>(key::NAMING).await? {
        if installed != backup.naming {
            return Err(Refusal::BackupNamingKey.into());
        }
        Some(old.get(key::NAMING_PART).await?.ok_or_else(corrupt)?)
    } else if let Some(part) = backup.carried_naming_part(&own.cert)? {
        Some(part)
    } else if check.installs() {
        None
    } else {
        return Err(Refusal::BackupNamingKey.into());
    };
    Ok(Installation { live, naming_part })
}

/// Check that what the backup keeps of a provider loss, and of a certificate refused, fits the
/// provider and certificate it names (Dispatch spec 12.6).
fn check_recovery(
    backup: &AppBackup,
    own: &OwnParts,
    protocols: &ProtocolSet,
) -> Result<(), AppError> {
    if backup
        .cert_refused
        .as_deref()
        .is_some_and(|hash| pubky_dispatch_core::enc::unb64_array::<32>(hash).is_err())
    {
        return Err(invalid("its refused certificate isn't a certificate hash"));
    }
    if backup.finished_list_upload.is_some_and(|end| {
        end > backup.meta.generation || own.own_doc.body().recovery_from.is_none()
    }) {
        return Err(invalid(
            "its completed list upload is ahead of its provider",
        ));
    }
    if let Some(saved) = &backup.loss_lists {
        saved.check(backup, &own.own_doc)?;
    }
    if let Some(answers) = &backup.loss_answers {
        answers.check(backup, &own.own_doc, &own.cert, protocols)?;
    }
    Ok(())
}

/// Where the restored app goes on in its feed, and the keys it opens entries with
/// ([`position`]).
struct Position {
    chain: ChainView,
    stubs: history::Stubs,
    known_kids: BTreeMap<[u8; 8], u64>,
    departed: BTreeMap<[u8; 16], u64>,
    receive_keys: BTreeMap<u64, HeldKey>,
    /// The highest `n` of those keys.
    n_floor: u64,
    cursor: Cursor,
}

/// Read the backup's view of the chain, its receive keys and its cursor (Dispatch spec 3.6,
/// 8.3, 12.4 step 1).
fn position(backup: &AppBackup, cert: &AppCert, clock: &dyn Clock) -> Result<Position, AppError> {
    let mut at = BTreeMap::new();
    for (seq, hash) in &backup.chain_at {
        at.insert(
            *seq,
            pubky_dispatch_core::enc::unb64_array::<32>(hash).map_err(|_| invalid("chain"))?,
        );
    }
    let mut batches = BTreeMap::new();
    for (id, time) in &backup.chain_batches {
        batches.insert(
            pubky_dispatch_core::enc::unb64_array::<16>(id).map_err(|_| invalid("chain"))?,
            *time,
        );
    }
    let mut chain = ChainView::import(backup.chain.clone(), at, batches)?;
    // The cursor moves made after the backup are lost with it: missing stubs aren't a
    // rollback until the service holds a cursor this app moved and it read after that.
    chain.restore = Some(RestorePending::Cursor);
    let stubs = history::Stubs::at_start(Some(&chain));
    let mut known_kids = BTreeMap::new();
    for (kid, n) in &backup.known {
        known_kids.insert(
            pubky_dispatch_core::enc::unb64_array::<8>(kid).map_err(|_| invalid("kids"))?,
            *n,
        );
    }
    let mut departed = BTreeMap::new();
    for (app, time) in &backup.departed {
        departed.insert(
            pubky_dispatch_core::enc::app_id_decode(app).map_err(|_| invalid("departures"))?,
            *time,
        );
    }
    // A held record that doesn't verify, such as one over its size cap (Dispatch wire
    // 3.4 Size), is signed again from the key the backup holds, with its `n` and kid, so
    // the restored app can always register a key it holds (Dispatch spec 12.4). A
    // registration the backup still had to send goes with its batch: the restored app
    // registers a key of its own, and the only batch a key holds is that one's.
    let mut receive_keys: BTreeMap<u64, HeldKey> = BTreeMap::new();
    for held in &backup.receive_keys {
        let mut held = held.clone();
        held.pending.clear();
        if ReceiveKeyRecord::verify(&held.record, cert).is_err() {
            let record =
                ReceiveKeyRecord::sign(&backup.keys, cert, ReceiveKeyBody::new(cert, &held.key))
                    .map_err(|_| invalid("a receive key it holds can't be signed"))?;
            held.record = record.signed().clone();
        }
        receive_keys.insert(held.key.n, held);
    }
    let n_floor = receive_keys.keys().next_back().copied().unwrap_or(0);
    let mut cursor = backup.cursor;
    // The service may hold a later cursor: the first move after the restore is sent.
    cursor.at_service = 0;
    cursor.deferred_since_ms = Some(clock.now_ms());
    Ok(Position {
        chain,
        stubs,
        known_kids,
        departed,
        receive_keys,
        n_floor,
        cursor,
    })
}

/// The unsigned edits of the app's record, and the expiry policies its record was signed with.
struct Edits {
    /// Held aside: no restore signs one, and its protocol decides
    /// ([`App::held_record_edit`]).
    held: record_members::HeldEdits,
    expiries: own_record::RecordExpiries,
    /// How many the restore can't hold aside, and leaves behind.
    left_behind: u64,
}

/// Check the protocols' part of the backup against those registered here: the certificate, the
/// layers, the unsigned edits of the record and the feed progress, each of a registered
/// protocol and in agreement with the others (Dispatch spec 4.2, 12.4). The edits are held
/// aside.
fn layers_and_edits(
    backup: &AppBackup,
    cert: &AppCert,
    protocols: &ProtocolSet,
) -> Result<(Vec<ProtocolLayer>, Edits), AppError> {
    // Every scope of the certificate is a registered protocol's, and each protocol
    // runs with it, before anything is written.
    protocols.check_cert(cert)?;
    protocols.check_own_certificate(cert)?;
    // The layers, checked before anything is written: a layer of a protocol not
    // registered here refuses the restore, rather than drop that data, and so does
    // a layer its protocol refuses. A registered protocol without a layer is handed
    // none.
    let layers = backup.layers()?;
    if let Some(layer) = layers.iter().find(|l| !protocols.contains(&l.protocol)) {
        return Err(invalid(&format!(
            "its layer of `{}` is of no registered protocol",
            layer.protocol
        )));
    }
    // So is an expiry of the record a protocol not registered here asked for.
    if let Some((name, _)) = backup
        .record_expiries
        .iter()
        .find(|(name, _)| !protocols.contains(name))
    {
        return Err(invalid(&format!(
            "its record expiry of `{name}` is of no registered protocol"
        )));
    }
    let mut expiry_owners = std::collections::BTreeSet::new();
    if backup
        .record_expiries
        .iter()
        .any(|(name, expiry)| !expiry.valid() || !expiry_owners.insert(name))
    {
        return Err(invalid(
            "its record expiry policies are invalid or repeated",
        ));
    }
    let pending = record_members::RecordEdits {
        members: backup.record_members.iter().cloned().collect(),
        changes: backup.record_changes.clone(),
    };
    let pending_members = &pending.members;
    if pending_members.len() != backup.record_members.len()
        || pending_members
            .keys()
            .any(|name| !expiry_owners.contains(name))
    {
        return Err(invalid(
            "its pending record members are repeated or lack an expiry",
        ));
    }
    record_members::check_carried(&pending, protocols)
        .map_err(|_| invalid("its pending record members are invalid or too large"))?;
    // The backup's unsigned edits are held aside, never pending: no restore signs
    // one, and its protocol decides (`App::held_record_edit`). The policies go in as
    // the backup's signed record has them.
    let carried: own_record::RecordExpiries = backup.record_expiries.iter().cloned().collect();
    let mut held = record_members::HeldEdits::default();
    pending.hold(&carried, &mut held);
    let expiries = pending.without(carried);
    if !layers.is_empty() && backup.beyond_cursor.is_none() {
        return Err(invalid(
            "its layers come without the feed beyond its cursor",
        ));
    }
    if let Some(beyond) = &backup.beyond_cursor {
        // Seen marks can outlive processed pairs. The whole original roster,
        // rather than just kinds still held in `proc/`, binds this progress to
        // its layers. An empty layer still has an entry; a new registration has
        // neither an original layer nor original progress (Dispatch spec 12.4).
        let owners: BTreeSet<_> = beyond.protocols.iter().collect();
        if owners.is_empty()
            || owners.len() != beyond.protocols.len()
            || owners.len() != layers.len()
            || layers.iter().any(|layer| !owners.contains(&layer.protocol))
            || beyond.processed.iter().any(|(_, pair)| {
                protocols
                    .of_kind(&pair.kind)
                    .is_some_and(|owner| !owners.contains(&owner.name))
            })
        {
            return Err(invalid("its feed progress and protocol layers disagree"));
        }
    }
    backup.waiting.validate(backup, protocols)?;
    seen_marks::check(&backup.seen_marks)?;
    let edits = Edits {
        held,
        expiries,
        left_behind: 0,
    };
    Ok((layers, edits))
}

/// What the restore takes from the store in place, or else from the backup
/// ([`from_the_store`]).
struct Newer {
    /// The renewed certificate refused, by its hash.
    cert_refused: Option<String>,
    /// The certificate with `claims.write` that the app's replaced.
    historical: Option<AppCert>,
    /// The generation whose list upload is finished.
    finished_list_upload: Option<u64>,
    /// The store's own app record, when it is the later one.
    record: Option<SignedDoc>,
    edits: Edits,
}

/// Decide between what the store restored in place holds and the backup, where the later one
/// counts: the certificate refused and the one replaced, a provider loss, the app's record and
/// the unsigned edits of it (Dispatch spec 4.2, 12.4 "The app's record", 12.6). What the store
/// holds and doesn't read is left behind and counted.
async fn from_the_store(
    old: &Reader,
    in_place: bool,
    backup: &AppBackup,
    own: &OwnParts,
    backup_historical: Option<AppCert>,
    mut edits: Edits,
    protocols: &ProtocolSet,
) -> Result<Newer, AppError> {
    let meta = &backup.meta;
    let mut finished_list_upload = backup.finished_list_upload;
    // The store's mark of a refused renewal, read as it is: one that doesn't read
    // names nothing, the backup's stands, and it is counted with what is left
    // behind; a read that meets the renewal again refuses it again and tells it.
    let live_refused = match old.get_raw(key::CERT_REFUSED.as_bytes()).await? {
        Some(bytes) => {
            let mark = state::decode::<String>(&bytes).ok();
            if mark.is_none() && in_place {
                edits.left_behind = edits.left_behind.saturating_add(1);
            }
            mark
        }
        None => None,
    };
    let cert_refused = match live_refused {
        Some(live) if in_place => Some(live),
        _ => backup.cert_refused.clone(),
    };
    let live_historical = if in_place {
        old.get::<SignedDoc>(writer_certs::REPLACED_CERT)
            .await?
            .and_then(|signed| AppCert::verify(&signed, &meta.identity).ok())
            .filter(|historical| {
                historical.app_id() == meta.app_id
                    && historical.signing_key() == backup.keys.signing_public()
                    && historical.bundle_key() == backup.keys.bundle_public()
                    && historical.has_permission(Permission::ClaimsWrite)
            })
    } else {
        None
    };
    let historical = match (live_historical, backup_historical) {
        (Some(live), Some(backup)) if live.issued_at() > backup.issued_at() => Some(live),
        (Some(live), None) => Some(live),
        (_, backup) => backup,
    };
    let mut newer_record = None;
    if in_place {
        if let Some(live) = old.get(recovery::keys::LOSS).await? {
            recovery::answers::SavedAnswers::check_destination(&live, backup, &own.own_doc)?;
        }
        finished_list_upload = recovery::lists::SavedLists::check_destination(
            old,
            backup.loss_lists.as_ref(),
            meta.generation,
            backup.finished_list_upload,
        )
        .await?;
        // The store's own unsigned edits, those it held aside already and those
        // its last run kept, are later than the backup's: held aside over them. One
        // that doesn't read is left behind and counted, never the restore's error.
        let live = match old.get_raw(key::RECORD_MEMBERS.as_bytes()).await? {
            None => record_members::RecordEdits::default(),
            Some(bytes) => state::decode(&bytes).unwrap_or_else(|_| {
                edits.left_behind = edits.left_behind.saturating_add(1);
                record_members::RecordEdits::default()
            }),
        };
        // The store's expiry policies: the asks of its unsigned edits, and the
        // policies its own record was signed with. Policies that don't read leave
        // both unknown, so neither is kept: its edits are left behind, and its
        // record isn't taken over the backup's.
        let live_expiries = match old.get_raw(key::RECORD_EXPIRIES.as_bytes()).await? {
            None => Some(own_record::RecordExpiries::default()),
            Some(bytes) => state::decode::<own_record::RecordExpiries>(&bytes).ok(),
        };
        let (held_before, unread) = record_members::HeldEdits::read(old, protocols).await?;
        edits.left_behind = edits.left_behind.saturating_add(unread);
        edits.held.members.extend(held_before.members);
        edits.held.accepts = held_before.accepts.or(edits.held.accepts.take());
        match &live_expiries {
            Some(live_expiries) => live.hold(live_expiries, &mut edits.held),
            None => {
                let unread = live.members.len() + usize::from(live.changes.accepts.is_some());
                let unread = u64::try_from(unread).unwrap_or(u64::MAX);
                edits.left_behind = edits.left_behind.saturating_add(unread).saturating_add(1);
            }
        }
        // The base a later record builds on: the store's own held record when it is
        // newer than the backup's under the same certificate (the later `updated_at`
        // wins, Dispatch spec 4.2), with the expiry policies it was signed with; the
        // published one is read before any record is signed. One that doesn't read
        // is left behind and counted: the first read takes what the Dispatch holds.
        let live_record = match old.get_raw(key::RECORD.as_bytes()).await? {
            None => None,
            Some(bytes) => {
                let held = state::decode::<SignedDoc>(&bytes).ok().and_then(|signed| {
                    AppRecord::verify(&signed, &meta.identity)
                        .ok()
                        .map(|held| (signed, held))
                });
                if held.is_none() {
                    edits.left_behind = edits.left_behind.saturating_add(1);
                }
                held
            }
        };
        if let Some((signed, held)) = live_record
            && held.cert().hash() == own.cert.hash()
            && held.updated_at() > own.record.updated_at()
        {
            match live_expiries {
                Some(live_expiries) => {
                    edits.expiries = live.without(live_expiries);
                    newer_record = Some(signed);
                }
                // A newer record without the policies it was signed with isn't kept.
                None => edits.left_behind = edits.left_behind.saturating_add(1),
            }
        }
    }
    // Only what a registered protocol can read and decide is kept; the rest is
    // left behind, and counted.
    let (held, unfit) = edits.held.fit(protocols);
    edits.held = held;
    edits.left_behind = edits.left_behind.saturating_add(unfit);
    edits
        .expiries
        .retain(|name, policy| protocols.contains(name) && policy.valid());
    Ok(Newer {
        cert_refused,
        historical,
        finished_list_upload,
        record: newer_record,
        edits,
    })
}

/// The deletes the app waits to see settled, from the backup and the store in place
/// ([`deletions`]).
struct Deletions<'a> {
    /// The put-back holds of the store.
    local_holds: put_back::Holds,
    grants: deletion::RestoreGrants<'a>,
    kept: deletion::Observations,
    /// What the backup's layers have settled.
    receipts: deletion::Receipts,
    /// The ones left behind.
    skipped: BTreeSet<deletion::Id>,
}

/// Decide which deletes the app goes on observing, by the certificates `authority` lists, the
/// newer own `identity.json` of the backup's and the store's (Dispatch spec 12.4).
async fn deletions<'a>(
    previous: Option<&Reader>,
    backup: &'a AppBackup,
    authority: &'a IdentityDoc,
    protocols: &ProtocolSet,
) -> Result<Deletions<'a>, AppError> {
    let (local_deletions, local_holds) = if let Some(reader) = previous {
        (deletion::load(reader).await?, put_back::load(reader).await?)
    } else {
        Default::default()
    };
    let grants = deletion::RestoreGrants::new(
        authority,
        &backup.naming,
        local_deletions
            .values()
            .chain(local_holds.values().map(|h| &h.observation)),
        backup
            .deletions
            .iter()
            .chain(backup.put_backs.iter().map(|h| &h.observation)),
    )?
    .for_app(backup.meta.app_id);
    let (mut kept, skipped) =
        deletion::restore(local_deletions, &backup.deletions, protocols, &grants)?;
    let receipts = deletion::layer_receipts(&backup.layers, &mut kept)?;
    Ok(Deletions {
        local_holds,
        grants,
        kept,
        receipts,
        skipped,
    })
}

/// What the store holds of the service's health, which counts only for the service the backup
/// names (Dispatch spec 12.6).
async fn previous_health(
    old: &Reader,
    live: Option<&Meta>,
    meta: &Meta,
) -> Result<health::ServiceHealth, AppError> {
    if live.is_some_and(|live| {
        live.generation == meta.generation
            && live.service_key == meta.service_key
            && live.origin == meta.origin
    }) {
        health::ServiceHealth::read(old, meta.generation).await
    } else {
        Ok(health::ServiceHealth::default())
    }
}

/// The deletes and put-back holds the restored app goes on with ([`put_backs`]).
struct Withdrawn {
    deletions: deletion::Observations,
    receipts: deletion::Receipts,
    put_backs: put_back::Holds,
    /// The ones left behind, which the protocols are told the number of.
    skipped: BTreeSet<deletion::Id>,
    /// The holds that ended, and what ended them.
    skipped_holds: put_back::SkippedHolds,
}

/// Decide which put-back holds go on, and settle the deletes and holds that a receipt or a
/// release already ended (Dispatch spec 12.4). A receipt the store and a layer both have must
/// say the same.
async fn put_backs(
    previous: Option<&Reader>,
    backup: &AppBackup,
    cert: &AppCert,
    protocols: &ProtocolSet,
    layers: &[ProtocolLayer],
    deletions: Deletions<'_>,
) -> Result<Withdrawn, AppError> {
    let Deletions {
        local_holds,
        grants,
        mut kept,
        receipts,
        mut skipped,
    } = deletions;
    let (put_backs, skipped_holds) = put_back::restore(
        previous.map(|reader| (reader, local_holds)),
        &backup.put_backs,
        protocols,
        &backup.meta,
        cert,
        &grants,
        layers,
    )
    .await?;
    for (id, local) in &skipped_holds.receipts {
        if let Some(carried) = receipts.get(id)
            && state::encode(carried)? != state::encode(local)?
        {
            return Err(corrupt());
        }
    }
    kept.retain(|id, _| {
        !skipped_holds.receipts.contains_key(id) && !skipped_holds.released.contains_key(id)
    });
    // A layer's receipt settles the observation. Its prepared replacement
    // may still be owed even when that preparation wrote a receipt.
    skipped.retain(|id| {
        !receipts.contains_key(id)
            && !skipped_holds.receipts.contains_key(id)
            && !skipped_holds.released.contains_key(id)
    });
    skipped.extend(&skipped_holds.ids);
    skipped.retain(|id| {
        !kept.contains_key(id)
            && !put_backs.contains_key(id)
            && !skipped_holds.receipts.contains_key(id)
            && !skipped_holds.released.contains_key(id)
    });
    Ok(Withdrawn {
        deletions: kept,
        receipts,
        put_backs,
        skipped,
        skipped_holds,
    })
}

/// Have each registered protocol check its layer of the backup, or that it has none, and give
/// the writes that install it (Dispatch spec 12.4). `previous` is the store the restore
/// replaces, for a restore that installs in place. A refused layer fails the restore; a check
/// of the sizes alone ([`LayerCheck::SizesOnly`]) goes on without its writes.
fn layer_writes(
    backup: &AppBackup,
    cert: &AppCert,
    protocols: &ProtocolSet,
    layers: &[ProtocolLayer],
    previous: Option<&Reader>,
    check: LayerCheck,
) -> Result<Vec<LocalWrite>, AppError> {
    let meta = &backup.meta;
    // Each protocol checks its layer against the identity's naming key, the one the
    // restored app goes on with, before anything is written; its writes land under
    // its own prefix.
    let mut layer_writes = Vec::new();
    for registered in protocols.iter() {
        let mut restoring = RestoreContext::new(meta.identity, meta.app_id, &backup.naming, cert);
        if let Some(old) = previous {
            restoring.previous = Some(context::PreviousInstallation {
                local: LocalView::new(
                    meta.identity,
                    meta.app_id,
                    old.store.store().as_ref(),
                    &old.ns,
                    &registered.name,
                ),
                protocols,
            });
        }
        let layer = layers.iter().find(|l| l.protocol == registered.name);
        match registered.protocol.restore_layer(layer, &restoring) {
            Ok(writes) => layer_writes.extend(protocols::qualify(&registered.name, writes)),
            Err(_) if check == LayerCheck::SizesOnly => {}
            Err(why) => {
                return Err(AppError::InvalidData(format!(
                    "the backup layer of `{}`: {why}",
                    registered.name
                )));
            }
        }
    }
    Ok(layer_writes)
}

/// The entries past the backup's cursor that the app handled or keeps ([`entries`]).
struct Entries {
    seen: BTreeSet<u64>,
    /// The entries stored locally, by local ID.
    parked: BTreeMap<u64, ParkedEntry>,
    /// The messages processed, each with its sender and `msg_id`.
    processed: Vec<([u8; 32], String, Processed)>,
}

/// Read what the backup carries of the entries past its cursor and of those stored unverified
/// (Dispatch spec 8.2, 12.4 "Stored entries").
fn entries(backup: &AppBackup) -> Result<Entries, AppError> {
    let (mut seen, mut parked, processed) = match &backup.beyond_cursor {
        Some(layer) => (
            layer.seen.iter().copied().collect::<BTreeSet<u64>>(),
            layer.parked.iter().cloned().collect::<BTreeMap<_, _>>(),
            layer
                .processed
                .iter()
                .map(|(rest, record)| {
                    let (sender, msg_id) = rest
                        .split_once('/')
                        .filter(|(_, msg_id)| !msg_id.is_empty())
                        .ok_or_else(|| invalid("processed pairs"))?;
                    let sender = pubky_dispatch_core::enc::pubky_key(sender)
                        .map_err(|_| invalid("processed pairs"))?;
                    pubky_dispatch_core::message::check_kind(&record.kind)
                        .map_err(|_| invalid("processed message kind"))?;
                    Ok((sender, msg_id.to_owned(), record.clone()))
                })
                .collect::<Result<Vec<_>, AppError>>()?,
        ),
        None => (BTreeSet::new(), BTreeMap::new(), Vec::new()),
    };
    for (id, entry) in &backup.waiting.entries {
        parked.insert(*id, entry.clone());
        if entry.generation == backup.cursor.generation {
            seen.insert(entry.seq);
        }
    }
    for notice in &backup.waiting.notices {
        if let events::Duty::StoredEntryDropped {
            seq, generation, ..
        } = &notice.duty
            && *generation == backup.cursor.generation
        {
            seen.insert(*seq);
        }
    }
    // An entry the cursor passed needs no mark.
    let seen: BTreeSet<u64> = seen
        .into_iter()
        .filter(|seq| *seq > backup.cursor.seq)
        .collect();
    Ok(Entries {
        seen,
        parked,
        processed,
    })
}

/// What the steps before decided of the restored app's state ([`restored_state`]).
struct StateParts {
    naming_part: KeyBundle,
    position: Position,
    /// The store's own record, when it is the later one.
    record: Option<SignedDoc>,
    cert_refused: Option<String>,
    deletions: deletion::Observations,
    receipts: deletion::Receipts,
    put_backs: put_back::Holds,
    seen: BTreeSet<u64>,
    parked: BTreeMap<u64, ParkedEntry>,
    health: health::ServiceHealth,
}

/// The restored app's state, in reconcile mode (Dispatch spec 12.4 step 2) and with a receive
/// key of its own still to register. The counters of local IDs and duty events are set after
/// ([`set_next_ids`]).
async fn restored_state(
    backup: &AppBackup,
    old: &Reader,
    clock: &dyn Clock,
    own: &OwnParts,
    parts: StateParts,
) -> Result<Box<AppState>, AppError> {
    Ok(Box::new(AppState {
        meta: backup.meta.clone(),
        keys: backup.keys.clone(),
        cert: own.cert.clone(),
        renewal: None,
        record: parts.record.unwrap_or_else(|| backup.record.clone()),
        naming: backup.naming.clone(),
        naming_part: parts.naming_part,
        scope_keys: ScopeKeys {
            keys: backup.scope_keys.clone(),
        },
        // A full-bundle request the backup holds may have been answered and its
        // parts read and dropped since, by the device it came from, leaving the
        // feed only stubs: the restore drops it, so the first read fetches and asks
        // once if a key is still missing. A repeated request keeps the service's
        // first time while it is pending, so a restore adds one request at most
        // (Dispatch wire 7.4.11).
        bundle: BundleState {
            full_requested_ms: None,
            ..backup.bundle.clone()
        },
        own_doc: own.own_doc.clone(),
        receive_keys: parts.position.receive_keys,
        known_kids: parts.position.known_kids,
        registrations: BTreeMap::new(),
        rotation: backup.rotation,
        device: backup.device,
        cursor: parts.position.cursor,
        chain: Some(parts.position.chain),
        held: backup.waiting.held.iter().copied().collect(),
        deletions: parts.deletions,
        deletion_receipts: parts.receipts,
        checked: checked::CheckedWrites::default(),
        history: history::HistoryCache::with_stubs(parts.position.stubs),
        put_backs: parts.put_backs,
        retries: backup.waiting.feed_retries.iter().copied().collect(),
        stored_retries: backup.waiting.retries.iter().copied().collect(),
        next_stored_id: next_stored_id(None, &parts.parked),
        parked_round: backup.waiting.round,
        seen: parts.seen,
        asked: backup
            .beyond_cursor
            .iter()
            .flat_map(|layer| layer.missed.iter().copied())
            .collect(),
        parked: parts.parked,
        departed: parts.position.departed,
        join: if backup.parts_to_take {
            JoinStep::Registered
        } else {
            JoinStep::Done
        },
        pending_effect: None,
        pending_record: None,
        // The newest record the Dispatch accepted, as the backup carries it apart from
        // the record held, which may be one whose `app.put` was refused or never
        // answered: repair of the accepted one waits for newer local intent to
        // settle, and never overwrites a later Homeserver copy (Dispatch spec 4.2).
        // The record held goes to the Dispatch again
        // only with the next change the protocol makes (`own_record.rs`).
        publication: own_record::RecordPublication::restored(backup.accepted.clone()),
        alarm: None,
        pause: None,
        restore: Some(RestoreState {
            n_floor: parts.position.n_floor,
            key_checked: false,
            key_open: true,
            key_current: false,
        }),
        base_unread: None,
        cert_refused: parts.cert_refused,
        unread_entry: None,
        // Checked at the first page after the restore, against the backup's
        // committed position (Dispatch spec 12.4 "The held cursor").
        restore_cursor: Some(held_cursor::RestoreCursor {
            generation: backup.cursor.generation,
            seq: backup.cursor.seq,
            restored_at_ms: clock.now_ms(),
            verdict: None,
        }),
        restore_page_owed: true,
        leave: None,
        service_time: None,
        health: health::DurableHealth::load_for_restore(old, &backup.meta, parts.health).await?,
        gone: None,
        next_duty: FIRST_DUTY,
        duty_epoch: state::DutyEpoch::random()?,
        erasing: None,
    }))
}

/// What the store restored in place keeps, or adds to the backup's, of the counterparties and
/// messages held, the outbox and the histories ([`StoreKeeps::read`]).
struct StoreKeeps {
    /// The counterparties the host holds, by their stored keys.
    held_counterparties: Vec<String>,
    outbox: send::LiveOutbox,
    /// The stored keys of what is kept of the histories and doesn't read, which the restore
    /// deletes, or writes anew with the value given ([`history::unreadable_rows`]).
    unread_history: Vec<(String, Option<history::FileRow>)>,
    /// The messages a protocol holds.
    held_messages: BTreeSet<String>,
    /// The messages an earlier restore holds.
    restore_held_messages: BTreeSet<String>,
}

impl StoreKeeps {
    /// Read it before the restore's commit replaces the store (Dispatch spec 11, 12.4 "The
    /// outbox").
    async fn read(
        old: &Reader,
        in_place: bool,
        meta: &Meta,
        cert: &AppCert,
        clock: &dyn Clock,
    ) -> Result<Self, AppError> {
        // A restore in place keeps the store's holds beside the backup's: a hold the host
        // set after the backup still holds (`App::hold_queued`).
        let held_counterparties = old
            .scan_raw(send::HOLD_PREFIX)
            .await?
            .into_iter()
            .map(|(rest, _)| rest)
            .collect();
        // What the store restored in place holds of its messages, which stays as it is:
        // the restore decides on each message from it (Dispatch spec 12.4). A fresh
        // restore holds nothing of any, and holds every delivery it puts back.
        let outbox = if in_place {
            send::LiveOutbox::read(old, meta, cert).await?
        } else {
            send::LiveOutbox::default()
        };
        // The wipe leaves what the device keeps of the histories, but none that doesn't read.
        let unread_history = if in_place {
            history::unreadable_rows(old).await?
        } else {
            Vec::new()
        };
        // The store's message holds, kept apart by kind for the deliveries the restored
        // outbox owes.
        let held_messages = if in_place {
            send::held_messages_of(old, clock.now_ms())
                .await?
                .into_iter()
                .map(|(msg_id, _)| msg_id)
                .collect()
        } else {
            BTreeSet::new()
        };
        let restore_held_messages = if in_place {
            send::restore_held_messages_of(old, clock.now_ms())
                .await?
                .into_iter()
                .map(|(msg_id, _)| msg_id)
                .collect()
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            held_counterparties,
            outbox,
            unread_history,
            held_messages,
            restore_held_messages,
        })
    }
}

/// Set the IDs the restored app gives out next, so that none is given twice: the local IDs of
/// the entries it stores, and the IDs and epoch of its duty events, which go on in place
/// (Dispatch spec 12.4).
async fn set_next_ids(
    state: &mut AppState,
    old: &Reader,
    backup: &AppBackup,
    carried: &Carried,
) -> Result<(), AppError> {
    // No local ID is given out twice: past the backup's counter, the counter of the
    // store restored in place, every ID a carried duty event names, and every entry
    // the backup brings back.
    let old_next = App::stored_next_of(old).await?;
    let duties_past = backup
        .duties
        .iter()
        .filter_map(|kept| kept.duty.stored_id())
        .map(|id| id.saturating_add(1))
        .max()
        .unwrap_or(0);
    let next_stored_id = state
        .next_stored_id
        .max(backup.stored_next)
        .max(old_next)
        .max(carried.stored_past)
        .max(duties_past);
    state.duty_epoch = carried.epoch.unwrap_or(state.duty_epoch);
    state.next_duty = carried.next_duty.max(FIRST_DUTY);
    state.next_stored_id = next_stored_id;
    Ok(())
}

/// The peers the store denies. On a restore in place they are kept beside the backup's, so a
/// deny made after the backup still wins locally before the next list read (Dispatch spec 7,
/// 12.4).
async fn held_denies(old: &Reader) -> Result<Vec<String>, AppError> {
    let mut held_denies = Vec::new();
    for (id, _) in old.scan_raw("lc/deny/").await? {
        pubky_dispatch_core::enc::pubky_key(&id).map_err(|_| corrupt())?;
        held_denies.push(id);
    }
    Ok(held_denies)
}

/// What a restore's commit writes beside the app's state and what it owes ([`write`]).
struct Writes<'a> {
    backup: &'a AppBackup,
    /// The store restored in place.
    previous: Option<&'a Reader>,
    /// The hash of the backup restored ([`LayerCheck::source`]).
    source: [u8; 32],
    newer: Newer,
    /// How many deletes and put-back holds are left behind.
    skipped: u64,
    skipped_holds: put_back::SkippedHolds,
    store: StoreKeeps,
    processed: Vec<([u8; 32], String, Processed)>,
    /// What installs the protocols' layers.
    layer_writes: Vec<LocalWrite>,
    /// The peers the store denies.
    held_denies: Vec<String>,
}

/// Every write of the restore's one commit, staged in `tx` (Dispatch spec 12.4): all is decided
/// and checked before. What fails here is mostly a write the store can't take in one batch,
/// over its sizes.
async fn write(
    app: &mut App,
    tx: &mut Tx,
    owed: &mut Owed,
    writes: Writes<'_>,
) -> Result<seen_marks::Installed, AppError> {
    let Writes {
        backup,
        previous,
        source,
        newer,
        skipped,
        skipped_holds,
        store,
        processed,
        layer_writes,
        held_denies,
    } = writes;
    clear(tx, previous.is_some(), &store.unread_history)?;
    write_recovery(tx, backup, &newer)?;
    write_state(app, tx, backup, previous, skipped_holds).await?;
    write_notices(app, tx, backup, owed)?;
    write_progress(app, tx, &processed, source)?;
    write_outbox(app, tx, backup, owed, &store)?;
    write_layers_and_edits(app, tx, &owed.names, &layer_writes, &newer.edits)?;
    write_deny_gap_and_counters(app, tx, backup, owed)?;
    owed.write_calls(app, backup, &held_denies, tx)?;
    write_left_behind(
        app,
        tx,
        owed,
        previous.is_some(),
        skipped,
        newer.edits.left_behind,
    )?;
    // Last: they take the room that is left.
    write_marks(app, tx, backup)
}

/// Delete what the store holds of the app, but for what a restore in place leaves, and write anew
/// the rows of the histories that need it.
fn clear(
    tx: &mut Tx,
    in_place: bool,
    unread_history: &[(String, Option<history::FileRow>)],
) -> Result<(), AppError> {
    // In place, the delivery state and put-back release tombstones stay: what
    // the world saw and what the owner ended is no state a backup takes back
    // (Dispatch spec 12.4). Onto any other store both go with the rest. Both
    // wipes are the same writes but the last, so a backup whose own check fits,
    // built onto an empty store, fits in place.
    let kept: Vec<_> = send::KEPT_IN_PLACE
        .into_iter()
        .chain([put_back::RELEASED_PREFIX])
        .chain(history::KEPT_IN_PLACE)
        .collect();
    tx.delete_all_but(&kept)?;
    if !in_place {
        tx.delete_prefixes(&kept)?;
    }
    for (key, anew) in unread_history {
        match anew {
            Some(row) => tx.put(key, row)?,
            None => tx.delete(key)?,
        }
    }
    Ok(())
}

/// Write the certificates the app has beside its own, and where a provider loss stands (Dispatch
/// spec 12.6).
fn write_recovery(tx: &mut Tx, backup: &AppBackup, newer: &Newer) -> Result<(), AppError> {
    // The certificate refused goes with its carried duty event, so a read that
    // finds it again refuses it with no second event; the store's own, newer in
    // place, wins.
    if let Some(hash) = newer.cert_refused.as_ref() {
        tx.put(key::CERT_REFUSED, hash)?;
    }
    if let Some(historical) = &newer.historical {
        tx.put(writer_certs::REPLACED_CERT, historical.signed())?;
    }
    if let Some(generation) = newer.finished_list_upload {
        tx.put(recovery::lists::FINISHED, &generation)?;
    }
    if let Some(saved) = &backup.loss_lists {
        saved.restore(tx)?;
    }
    if let Some(answers) = &backup.loss_answers {
        tx.put(recovery::keys::LOSS, answers.loss())?;
    }
    Ok(())
}

/// Write the app's state, once the bounds on stored entries, the settled record writes and the
/// put-back holds that ended have changed it (Dispatch spec 8.2, 12.4).
async fn write_state(
    app: &mut App,
    tx: &mut Tx,
    backup: &AppBackup,
    previous: Option<&Reader>,
    skipped_holds: put_back::SkippedHolds,
) -> Result<(), AppError> {
    // Age and capacity selection use the backup's verified observation, never
    // the restoring device's clock. Selection joins the installation commit.
    let drops = app.waiting_drops_at(None, backup.taken_service_ms);
    let change = app.waiting_change(tx.next_duty(app.state.next_duty), None, None, &drops)?;
    change.stage(app, tx)?;
    app.restore_record_settlements(&backup.record_settlements, previous, tx)
        .await?;
    app.end_skipped_publications(skipped_holds, previous, tx)
        .await?;
    app.state.stage_restore(tx)
}

impl AppState {
    /// Stage the restored state after clearing the namespace in the same commit (Dispatch spec 12.4).
    fn stage_restore(&mut self, tx: &mut Tx) -> Result<(), AppError> {
        tx.put(key::META, &self.meta)?;
        self.health.stage_restore(tx)?;
        tx.put(key::KEYS, &self.keys)?;
        tx.put(key::CERT, self.cert.signed())?;
        tx.put(key::RECORD, &self.record)?;
        self.publication.stage_restore(tx)?;
        tx.put(key::NAMING, &self.naming)?;
        tx.put(key::NAMING_PART, &self.naming_part)?;
        for scope_key in &self.scope_keys.keys {
            tx.put(
                &key::scope(scope_key.data_epoch, &scope_key.scope),
                scope_key,
            )?;
        }
        tx.put(key::BUNDLE, &self.bundle)?;
        let doc = self.own_doc.clone();
        tx.put(
            &key::ident_doc(&self.meta.identity),
            &state::CachedDoc {
                doc: doc.signed().clone(),
                reads: Default::default(),
            },
        )?;
        tx.put(
            &key::ident_floor(&self.meta.identity),
            &state::Floor {
                version: doc.version(),
                generation: doc.generation(),
            },
        )?;
        tx.put(
            &key::ident_body(&self.meta.identity, doc.version()),
            &pubky_dispatch_core::enc::b64(&doc.body_hash()),
        )?;
        for (n, held) in &self.receive_keys {
            tx.put(&key::receive_key(*n), held)?;
        }
        for (kid, n) in &self.known_kids {
            tx.put(&key::kid(kid), &state::KnownKid { n: *n })?;
        }
        tx.put(key::ROTATION, &self.rotation)?;
        tx.put(key::DEVICE, &self.device)?;
        tx.put(key::CURSOR, &self.cursor)?;
        for (app, at) in &self.departed {
            tx.put(&key::departed(app), at)?;
        }
        for seq in &self.asked {
            tx.put(&key::asked(*seq), &true)?;
        }
        for seq in &self.seen {
            tx.put(&key::seen(*seq), &())?;
        }
        for (id, parked) in &self.parked {
            tx.put(&key::parked(*id), parked)?;
        }
        for observed in self.deletions.values() {
            tx.put(&observed.store_key(), observed)?;
        }
        for receipt in self.deletion_receipts.values() {
            tx.put(&receipt.store_key(), receipt)?;
        }
        for hold in self.put_backs.values() {
            tx.put(&hold.store_key(), hold)?;
        }
        for (seq, held) in &self.held {
            tx.put(&key::held(*seq), held)?;
        }
        for (seq, retry) in &self.retries {
            tx.put(&key::retry(*seq), retry)?;
        }
        for (id, retry) in &self.stored_retries {
            tx.put(&key::stored_retry(*id), retry)?;
        }
        tx.put(key::PARKED_NEXT, &self.parked_round)?;
        tx.put(key::STORED_NEXT, &self.next_stored_id)?;
        tx.put(key::JOIN, &self.join)?;
        if let Some(check) = &self.restore_cursor {
            tx.put(key::RESTORE_CURSOR, check)?;
        }
        if self.restore_page_owed {
            tx.put(key::RESTORE_PAGE, &true)?;
        }
        if let Some(restore) = &self.restore {
            tx.put(key::RESTORE, restore)?;
        }
        if let Some(chain) = self.chain.as_mut() {
            chain.write_all(tx)?;
        }
        Ok(())
    }
}

/// Write the kept peers, and the notices owed that the store doesn't hold (Dispatch spec 7,
/// 12.4 "Notices owed to the protocol"). Those of the put-back holds join the store's here,
/// since the settlements before may have ended a hold.
fn write_notices(
    app: &mut App,
    tx: &mut Tx,
    backup: &AppBackup,
    owed: &mut Owed,
) -> Result<(), AppError> {
    backup.peers.install(tx, backup.meta.generation)?;
    // The host is told what the restore brought back unverified, and what the
    // backup left out, until it acknowledges (Dispatch spec 7, 12.4): one of the
    // backup's own writes, so its size is the backup's.
    let (kept, replies) = backup.peers.unverified_counts();
    let left_out = backup.peers.left_out();
    if kept > 0 || replies > 0 || left_out != ListsLeftOut::Nothing {
        app.keep_duty(
            tx,
            events::Duty::ListsUnverified {
                kept,
                replies,
                contributed: false,
                left_out,
            },
        )?;
    }
    for notice in &owed.own_notices {
        app.keep_duty_for(tx, notice.to.clone(), notice.duty.clone())?;
    }
    // The waits the restored holds re-offer, once their settlements are restored,
    // which can end a hold: each joins the store's copy as the backup's do. A hold
    // of an earlier generation can only end, so its wait isn't told again.
    let mut protocol_notices = Vec::new();
    for hold in app
        .state
        .put_backs
        .values()
        .filter(|h| h.waited && !app.can_only_end(h))
    {
        // The protocol's local preparation may have been acknowledged after
        // this backup, or left behind with a layer. Reoffer the same delete.
        let notice = events::KeptDuty {
            to: vec![hold.observation.owner.clone()],
            duty: events::Duty::PutBackWaits {
                key: hold.observation.key,
                delete: hold.observation.delete,
            },
        };
        if !owed.backup_notices.contains(&notice) && !protocol_notices.contains(&notice) {
            protocol_notices.push(notice);
        }
    }
    for notice in &protocol_notices {
        notice.check_owners(&app.protocols)?;
        if !owed.join_held(notice)? {
            app.keep_duty_for(tx, notice.to.clone(), notice.duty.clone())?;
        }
    }
    for notice in &owed.waiting_notices {
        app.keep_duty_for(tx, notice.to.clone(), notice.duty.clone())?;
    }
    Ok(())
}

/// Write the messages processed, the first listing owed, the backup's hash and the start of
/// telling the stored entries again (Dispatch spec 8.2, 12.4).
fn write_progress(
    app: &App,
    tx: &mut Tx,
    processed: &[([u8; 32], String, Processed)],
    source: [u8; 32],
) -> Result<(), AppError> {
    for (sender, msg_id, record) in processed {
        feed::processed_writes(tx, sender, msg_id, &record.kind, record.hash, record.at_ms)?;
    }
    records::owe_first_listing(tx, &app.protocols)?;
    // The backup named in the commit that restores it, so the same one restored
    // again finds it done (Dispatch spec 12.4).
    tx.put(key::RESTORED_FROM, &pubky_dispatch_core::enc::b64(&source))?;
    // The entries it brings back are told to the protocol again, in steps after
    // the restore commits (Dispatch spec 12.4).
    parked::Retell::start(&app.state, tx)?;
    Ok(())
}

/// Write the outbox, and the counterparties held (Dispatch spec 11, 12.4 "The outbox").
fn write_outbox(
    app: &mut App,
    tx: &mut Tx,
    backup: &AppBackup,
    owed: &Owed,
    store: &StoreKeeps,
) -> Result<(), AppError> {
    // The give-ups the store restored in place still tells, and those the backup
    // carries as duty events: such a message isn't delivered or told again.
    let mut told = owed.carried.given_up.clone();
    told.extend(
        backup
            .duties
            .iter()
            .filter_map(|kept| kept.duty.given_up().map(str::to_owned)),
    );
    app.reinstall_outbox(
        backup,
        &told,
        &store.outbox,
        &store.held_messages,
        &store.restore_held_messages,
        tx,
    )?;
    // One the backup holds too is put back with its outbox.
    for rest in store
        .held_counterparties
        .iter()
        .filter(|rest| !backup.held_counterparties.contains(rest))
    {
        if let Ok(pubky) = pubky_dispatch_core::enc::unb64_array::<32>(rest) {
            send::put_hold(tx, &pubky)?;
        }
    }
    Ok(())
}

/// Write the protocols' layers and names, and the record edits held aside with the record's
/// expiry policies (Dispatch spec 4.2, 12.4).
fn write_layers_and_edits(
    app: &mut App,
    tx: &mut Tx,
    names: &[String],
    layer_writes: &[LocalWrite],
    edits: &Edits,
) -> Result<(), AppError> {
    tx.local(layer_writes)?;
    tx.put(key::PROTOCOLS, &names)?;
    if !edits.expiries.is_empty() {
        tx.put(key::RECORD_EXPIRIES, &edits.expiries)?;
    }
    // The store is written anew: every held edit goes back, once, and all are
    // told in one event, in place of what the store told of them before.
    edits.held.put(tx)?;
    app.tell_held_record_edits(tx, &edits.held)?;
    Ok(())
}

/// Write the deny list gap the protocols are owed, and the counters of the duty events
/// (Dispatch spec 8.3, 12.4 "Deny list").
fn write_deny_gap_and_counters(
    app: &App,
    tx: &mut Tx,
    backup: &AppBackup,
    owed: &Owed,
) -> Result<(), AppError> {
    // Each protocol's layer is its state as committed when the backup was taken,
    // which may lack a deny list change or gap it was owed then: a backup
    // carries no deny list call and no gap, and the feed doesn't hand again what
    // the backup's cursor passed. So every restore by an app holding
    // `lists.read` notes a gap in the deny list's history at the restored
    // cursor, owed to every protocol, in this commit, and each is told the full
    // list after the carried calls (Dispatch spec 8.3). The namespace's delete
    // above takes the `dgap` the store held, so no earlier gap moves it.
    if app.state.cert.has_permission(Permission::ListsRead) {
        tx.put(
            feed::DENY_GAP,
            &feed::OwedGap {
                generation: backup.cursor.generation,
                seq: backup.cursor.seq,
                to: owed.names.clone(),
            },
        )?;
    }
    tx.put(key::DUTY_NEXT, &tx.next_duty(app.state.next_duty))?;
    tx.put(key::DUTY_EPOCH, &app.state.duty_epoch)?;
    Ok(())
}

/// Tell the protocols how much is left behind (Dispatch spec 12.4 "Notices owed to the
/// protocol").
fn write_left_behind(
    app: &mut App,
    tx: &mut Tx,
    owed: &Owed,
    in_place: bool,
    skipped: u64,
    edits_left_behind: u64,
) -> Result<(), AppError> {
    // What didn't read is left behind, and the protocol told how much.
    let lost_owed = owed
        .carried
        .lost_owed
        .saturating_add(owed.calls_left_behind)
        .saturating_add(skipped);
    // In place the store counts what didn't read in it, which the backup counted
    // too when it came from that store: the larger count, never both.
    let lost_duties = if in_place {
        owed.carried.lost_duties.max(owed.duties_left_behind)
    } else {
        owed.carried
            .lost_duties
            .saturating_add(owed.duties_left_behind)
    };
    if lost_duties > 0 || lost_owed > 0 || edits_left_behind > 0 {
        app.keep_duty(
            tx,
            events::Duty::RestoreLeftBehind {
                duty_events: lost_duties,
                owed_calls: lost_owed,
                record_edits: edits_left_behind,
            },
        )?;
    }
    Ok(())
}

/// Write the backup's seen marks, and say which are left out ([`clear`] took the store's own).
fn write_marks(
    app: &App,
    tx: &mut Tx,
    backup: &AppBackup,
) -> Result<seen_marks::Installed, AppError> {
    // Last, in the room the rest leaves: the backup's marks, in place of the store's
    // own, which the namespace's delete above took (Dispatch spec 12.4).
    let ns = app.ns.clone();
    let left = seen_marks::write(&ns, tx, &backup.seen_marks)?;
    Ok(seen_marks::Installed {
        incomplete: backup.seen_marks_incomplete || !left.is_empty(),
        left,
    })
}

/// What a restore is whose writes are over the sizes (`error`): the backup's own refusal,
/// unless the backup fits on its own, built onto the empty store of `alone` as its check builds
/// it. Then what this store holds of an earlier installation beside it is what doesn't fit,
/// whatever the order of the writes ([`Refusal::CarriedTooLarge`]). `alone` is `None` for a
/// check, which has an empty store already.
async fn too_large(
    error: AppError,
    alone: Option<(AppEnv, ProtocolSet, AppConfig)>,
    backup: &AppBackup,
    naming_part: &KeyBundle,
    owed: &Owed,
) -> Result<Restorable, AppError> {
    let Some((empty, protocols, config)) = alone else {
        return restore_build_error(error);
    };
    // One that fails there for any reason doesn't fit on its own.
    let mut authenticated = backup.clone();
    authenticated.naming_part = Some(naming_part.clone());
    let on_its_own =
        App::restore_commit(empty, protocols, config, &authenticated, LayerCheck::Full).await;
    if !matches!(on_its_own, Ok(Restorable::Ready(..))) {
        return restore_build_error(error);
    }
    Ok(Restorable::CarriedTooLarge {
        duty_events: owed.beside_the_backup(key::DUTY_PREFIX),
        owed_calls: owed.beside_the_backup(key::OWED_PREFIX),
    })
}

/// Start the restored app, once its commit is in the store: tell its protocols the stored
/// entries again, offer them the duty events kept, and tell them of the marks left out
/// (Dispatch spec 12.4).
async fn finish_restored(mut app: App, marks: seen_marks::Installed) -> Result<App, AppError> {
    // Committed: a failure here leaves the rest to the next read.
    let _ = app.retell_restored().await;
    let kept = app.kept_duties_noted().await?;
    app.events.queue(kept);
    // Marks left out: each protocol is told once (Dispatch spec 12.4).
    if marks.incomplete {
        for protocol in app.protocols.names() {
            app.events.push(AppEvent::SeenMarksIncomplete { protocol });
        }
    }
    app.await_waiting_senders().await?;
    Ok(app)
}
