//! Inbox retention under pressure, as the service applies it (Dispatch wire 7.4.4, 9.1): an
//! entry goes once every current target that isn't lagging has passed it; an app whose
//! unread entries pass its share of the inbox quota is marked lagging while another app
//! reads; a lagging app is told what went unread in a `missed` item; and an entry left with
//! no current target becomes an `unreadable` item. A removed app is purged, as the service
//! purges it (Dispatch wire 9.1).

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::claims::Claim;

use super::{Inner, Item};

/// The bytes an entry counts besides its envelope, and an unreadable item in all (Dispatch
/// wire 9.2 `entry_overhead_bytes`).
const ENTRY_OVERHEAD_BYTES: u64 = 256;

/// The entries one release deleted that a lagging target hadn't read.
#[derive(Clone, Copy, Debug)]
struct Misses {
    entries: u64,
    from: u64,
    until: u64,
}

impl Inner {
    /// The apps current now (Dispatch spec 3.4), expired ones included: the targets an entry
    /// waits for, and the apps the inbox quota is shared among.
    pub(super) fn current_app_ids(&self) -> Vec<[u8; 16]> {
        let kept: std::collections::BTreeSet<[u8; 16]> =
            self.kept_app_ids.iter().copied().collect();
        self.apps
            .keys()
            .filter(|app| !kept.contains(*app) && self.app_current_by(&self.apps, app, false))
            .copied()
            .collect()
    }

    fn cursor_of(&self, app: &[u8; 16]) -> u64 {
        self.apps.get(app).map_or(0, |held| held.cursor)
    }

    fn marked_lagging(&self, app: &[u8; 16]) -> bool {
        self.apps.get(app).is_some_and(|held| held.lagging)
    }

    fn set_lagging(&mut self, apps: &[[u8; 16]], lagging: bool) {
        for app in apps {
            if let Some(held) = self.apps.get_mut(app) {
                held.lagging = lagging;
            }
        }
    }

    /// The bytes of the inbox `app` hasn't read, as its lagging is measured: each entry
    /// targeting it and each unreadable item past its cursor; `missed` items count for
    /// nothing.
    fn unread_bytes(&self, app: &[u8; 16]) -> u64 {
        let cursor = self.cursor_of(app);
        self.items
            .iter()
            .filter(|item| item.seq() > cursor)
            .map(|item| match item {
                Item::Entry {
                    envelope, targets, ..
                } if targets.contains(app) => u64::try_from(envelope.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(ENTRY_OVERHEAD_BYTES),
                Item::Unreadable { .. } => ENTRY_OVERHEAD_BYTES,
                _ => 0,
            })
            .fold(0, u64::saturating_add)
    }

    /// Each app's unread entries, and of those the ones it is the only current target of
    /// (Dispatch wire 7.4.12 `unread_entries`, `sole_target_unread`), using precomputed `current`.
    pub(super) fn unread_counts_with(&self, app: &[u8; 16], current: &[[u8; 16]]) -> (u64, u64) {
        // A purged app has no cursor: none of the entries naming it counts as unread for it,
        // as at the service.
        if self.apps.get(app).is_some_and(|held| held.purged) {
            return (0, 0);
        }
        let cursor = self.cursor_of(app);
        let (mut unread, mut sole) = (0_u64, 0_u64);
        for item in &self.items {
            if let Item::Entry { seq, targets, .. } = item
                && *seq > cursor
                && targets.contains(app)
            {
                unread += 1;
                let current_targets = targets.iter().filter(|t| current.contains(t)).count();
                if current_targets == 1 && current.contains(app) {
                    sole += 1;
                }
            }
        }
        (unread, sole)
    }

    /// Set lagging marks, at a request that brings the pressure: an append, before and
    /// after it, or a change of the current apps (Dispatch wire 7.4.4). An app whose unread
    /// bytes exceed its share, the quota divided among the current apps, is marked, but
    /// only while another current app is reading: unmarked, and within its share. When none
    /// is, none is marked and the marks set before end. Entries only marked apps were
    /// holding go now, each in its app's `missed` item.
    pub(super) fn judge_lagging(&mut self) {
        let current = self.current_app_ids();
        if current.is_empty() {
            return;
        }
        let apps = u64::try_from(current.len()).unwrap_or(u64::MAX).max(1);
        let share = self.enroll_limits.quota_bytes / apps;
        let over: Vec<[u8; 16]> = current
            .iter()
            .filter(|app| self.unread_bytes(app) > share)
            .copied()
            .collect();
        let reading = current
            .iter()
            .any(|app| !over.contains(app) && !self.marked_lagging(app));
        if !reading {
            self.set_lagging(&current, false);
            return;
        }
        self.set_lagging(&over, true);
        self.release_passed(&current, true);
    }

    /// After a cursor moved: what every reader an item waits for has passed goes. An entry
    /// with no current target waits: only a departure converts it (Dispatch wire 7.4.4
    /// "Unreadable items").
    pub(super) fn after_cursor_move(&mut self) {
        self.count_change();
        let current = self.current_app_ids();
        self.release_passed(&current, true);
        self.forget_deleted_keys();
    }

    /// Forget the deleted keys nothing refers to (Dispatch spec 10.3, wire 9.1), as the
    /// service does: the record's current write is its delete, written here, not taken
    /// from a recovery upload; the cursor of every app the held `identity.json` lists that
    /// isn't revoked or departed is at or past it, lagging or not, an app with no cursor
    /// here holding every key; and no divergent upload names the key. With no document held,
    /// nothing goes. The record goes, so its delete shows as its stub, its reads are `404`,
    /// and a create at the key starts afresh.
    fn forget_deleted_keys(&mut self) {
        let Some(doc) = self.doc.as_ref() else {
            return;
        };
        let waited: Vec<u64> = doc
            .body()
            .apps
            .iter()
            .map(|listed| listed.app_id)
            .filter(|app| {
                !self.kept_app_ids.contains(app)
                    && !self.apps.get(app).is_some_and(|held| held.departed)
            })
            .map(|app| self.cursor_of(&app))
            .collect();
        let shared = &mut self.shared;
        let divergent = &shared.divergent;
        shared.records.retain(|key, held| {
            !held.state.deleted
                || held.uploaded.is_some()
                || divergent.contains_key(key)
                || waited.iter().any(|cursor| *cursor < held.seq)
        });
    }

    /// The sweep the service runs once a minute of service time (Dispatch wire 9.1), at the
    /// first request a minute after the last: invite codes that expired or ran out go.
    pub(super) fn minute_sweep(&mut self) {
        let now = self.now();
        let shared = &mut self.shared;
        if shared
            .swept_at
            // A mark ahead of the clock, left before it stepped back, is due at once, as at
            // the service.
            .is_some_and(|at| at <= now && now < at.saturating_add(60_000))
        {
            return;
        }
        shared.swept_at = Some(now);
        shared
            .invites
            .retain(|_, invite| invite.uses < invite.max_uses && now < invite.expires_at);
    }

    /// Purge the removed apps that may go, every one or only those of `among`, as the
    /// service does at a delivery, a revocation and the batch or upload that resolves an
    /// app's last open attempt (Dispatch wire 9.1): a revoked or departed app, or an App ID an
    /// enrollment named, that the newest `identity.json` lists in neither `apps` nor
    /// `removed`, whose departure's rotation is done, and that owns no attempt open or
    /// `unknown`.
    pub(super) fn purge_removed(&mut self, among: Option<&[[u8; 16]]>) {
        let Some(doc) = &self.doc else {
            return;
        };
        let removed = self
            .apps
            .iter()
            .filter(|(_, held)| held.departed && !held.purged)
            .map(|(id, _)| *id)
            .chain(self.kept_app_ids.iter().copied());
        let owners: BTreeSet<[u8; 16]> =
            self.shared.claims.values().flat_map(open_owners).collect();
        let gone: BTreeSet<[u8; 16]> = removed
            .filter(|id| among.is_none_or(|among| among.contains(id)))
            .filter(|id| doc.listed_cert(id).is_none() && !doc.lists_removed(id))
            .filter(|id| {
                self.apps
                    .get(id)
                    .is_none_or(|held| held.departed_at.is_none() || held.rotated)
            })
            .filter(|id| !owners.contains(id))
            .collect();
        for app in gone {
            self.purge_app(&app);
        }
    }

    /// Purge the removed apps whose last open or `unknown` attempt a request resolved,
    /// `before` holding the claims as they were before it.
    pub(crate) fn purge_released(&mut self, before: &BTreeMap<[u8; 32], Claim>) {
        let still: BTreeSet<[u8; 16]> = self.shared.claims.values().flat_map(open_owners).collect();
        let released: Vec<[u8; 16]> = before
            .values()
            .flat_map(open_owners)
            .filter(|owner| !still.contains(owner))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !released.is_empty() {
            self.purge_removed(Some(&released));
        }
    }

    /// What the Dispatch holds of `app` goes, down to its App ID, its revocation or departure
    /// time and rotation, and its kids (Dispatch wire 9.1, spec 3.6): its record and
    /// certificates, receive keys, cursor, last-seen time, lagging mark, full-bundle
    /// request, key bundle parts and listing. Its claims, records and the entries naming it
    /// stay, and so do its kids, so none is registered again and an envelope wrapped to one
    /// is told the app isn't current.
    fn purge_app(&mut self, app: &[u8; 16]) {
        if let Some(held) = self.apps.get_mut(app) {
            held.record = None;
            held.record_at = None;
            held.cert = None;
            held.renewed = None;
            held.receive_key = None;
            held.receive_n = None;
            held.cursor = 0;
            held.lagging = false;
            held.full_requested = None;
            held.full_completed = None;
            held.last_seen = None;
            held.purged = true;
        }
        self.bundles.remove(app);
        self.listed_at_epoch.remove(app);
    }

    /// After the chain item of a delivery, a revocation or a leave, `was` holding the apps
    /// current before it: an app it no longer makes current stops holding entries, each
    /// entry left with no current target becomes an unreadable item, a departed app's mark
    /// ends, and when the set of current apps changed, and with it the shares, the marks
    /// are judged again. An app no longer current loses its push registration (Dispatch wire
    /// 8.1).
    pub(super) fn after_departure(&mut self, mut was: Vec<[u8; 16]>) {
        let mut current = self.current_app_ids();
        self.push.retain(|app, _| current.contains(app));
        self.release_passed(&current, false);
        self.convert_unreadable(&current);
        let gone: Vec<[u8; 16]> = self
            .apps
            .iter()
            .filter(|(app, held)| held.lagging && !current.contains(*app))
            .map(|(app, _)| *app)
            .collect();
        self.set_lagging(&gone, false);
        was.sort_unstable();
        current.sort_unstable();
        if was != current {
            self.judge_lagging();
        }
    }

    /// Release what every reader it waits for has passed (Dispatch wire 9.1), for the apps
    /// `current`; with `marks`, entries don't wait for the ones of them marked lagging:
    /// - an entry with a current target goes once every current target that isn't lagging
    ///   has its cursor at or past it, and a lagging target that hadn't read it gets a
    ///   `missed` item for it;
    /// - an unreadable item goes once every current app has passed it;
    /// - a `missed` item goes once its app has passed it, or isn't current.
    fn release_passed(&mut self, current: &[[u8; 16]], marks: bool) {
        let lagging: Vec<[u8; 16]> = current
            .iter()
            .filter(|app| marks && self.marked_lagging(app))
            .copied()
            .collect();
        let cursors: BTreeMap<[u8; 16], u64> = current
            .iter()
            .map(|app| (*app, self.cursor_of(app)))
            .collect();
        let passed = |app: &[u8; 16], seq: u64| cursors.get(app).is_some_and(|at| *at >= seq);
        let mut misses: BTreeMap<[u8; 16], Misses> = BTreeMap::new();
        let keep = self.keep_passed;
        self.items.retain(|item| {
            let Item::Entry {
                seq,
                targets,
                accepted_at,
                ..
            } = item
            else {
                return true;
            };
            let held = keep
                || !targets.iter().any(|target| current.contains(target))
                || targets.iter().any(|target| {
                    current.contains(target) && !lagging.contains(target) && !passed(target, *seq)
                });
            if held {
                return true;
            }
            for target in targets
                .iter()
                .filter(|target| lagging.contains(target) && !passed(target, *seq))
            {
                misses
                    .entry(*target)
                    .and_modify(|missed| {
                        missed.entries = missed.entries.saturating_add(1);
                        missed.from = missed.from.min(*accepted_at);
                        missed.until = missed.until.max(*accepted_at);
                    })
                    .or_insert(Misses {
                        entries: 1,
                        from: *accepted_at,
                        until: *accepted_at,
                    });
            }
            false
        });
        for (app, missed) in misses {
            self.record_missed(app, missed);
        }
        self.items.retain(|item| match item {
            Item::Unreadable { seq, scripted, .. } => {
                *scripted || current.is_empty() || !current.iter().all(|app| passed(app, *seq))
            }
            Item::Missed {
                seq,
                app: Some(app),
                ..
            } => current.contains(app) && !passed(app, *seq),
            _ => true,
        });
    }

    /// Record `missed` for `app`: a `missed` item at a new `seq`, replacing one the app
    /// hasn't passed with one covering both.
    fn record_missed(&mut self, app: [u8; 16], mut missed: Misses) {
        let cursor = self.cursor_of(&app);
        self.items.retain(|item| match item {
            Item::Missed {
                seq,
                app: Some(of),
                entries,
                from,
                until,
            } if *of == app && *seq > cursor => {
                missed.entries = missed.entries.saturating_add(*entries);
                missed.from = missed.from.min(*from);
                missed.until = missed.until.max(*until);
                false
            }
            _ => true,
        });
        let seq = self.next_seq();
        self.items.push(Item::Missed {
            seq,
            app: Some(app),
            entries: missed.entries,
            from: missed.from,
            until: missed.until,
        });
    }

    /// Turn each entry left with no current target into an unreadable item at a new `seq`,
    /// in their order (Dispatch wire 7.4.4, spec 8.2): its envelope goes, and it keeps its
    /// entry ID, sender and acceptance time.
    fn convert_unreadable(&mut self, current: &[[u8; 16]]) {
        let mut left = Vec::new();
        self.items.retain(|item| match item {
            Item::Entry {
                seq,
                sender,
                accepted_at,
                targets,
                ..
            } if !targets.iter().any(|target| current.contains(target)) => {
                left.push((*seq, *sender, *accepted_at));
                false
            }
            _ => true,
        });
        for (entry_seq, sender, accepted_at) in left {
            let seq = self.next_seq();
            let entry_id = self.entry_id(entry_seq);
            self.items.push(Item::Unreadable {
                seq,
                entry_id,
                sender,
                accepted_at,
                scripted: false,
            });
        }
    }
}

/// The owners of an attempt open or `unknown` on `claim` (Dispatch wire 6.8).
fn open_owners(claim: &Claim) -> impl Iterator<Item = [u8; 16]> + '_ {
    claim
        .attempts
        .iter()
        .filter(|attempt| !claim.tombstone && attempt.outcome.unresolved())
        .map(|attempt| attempt.owner)
}
