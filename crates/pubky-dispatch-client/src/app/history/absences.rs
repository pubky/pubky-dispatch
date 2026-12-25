//! What reads ahead of the feed didn't find at the Dispatch.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use super::super::feed::received_order;
use super::super::{App, AppState, FeedPosition};

/// Where the app read, ahead of the feed, that the Dispatch has no record at a key, for those it
/// holds nothing of: a record held says it itself. Such a record may have moved since the app last
/// heard of its history record. In memory only: after a restart, what the app holds of both is as
/// of the feed again.
#[derive(Clone, Debug, Default)]
pub(in crate::app) struct Absences {
    /// By the key read.
    records: BTreeMap<[u8; 32], FeedPosition>,
    /// The latest page of a listing, by the collection's name: it had every record there was.
    listings: BTreeMap<String, FeedPosition>,
}

impl Absences {
    /// The later of what a read of `key` and a listing of `collection` say. Where their order
    /// can't be told, the read's.
    pub(in crate::app) fn of(
        &self,
        state: &AppState,
        collection: &str,
        key: &[u8; 32],
    ) -> Option<FeedPosition> {
        let read = self.of_key(key);
        let listed = self.listings.get(collection).copied();
        match (read, listed) {
            (Some(read), Some(listed)) => Some(later(state, read, listed)),
            (read, listed) => read.or(listed),
        }
    }

    pub(in crate::app) fn of_key(&self, key: &[u8; 32]) -> Option<FeedPosition> {
        self.records.get(key).copied()
    }
}

/// The later of two positions, `at` where their order can't be told.
pub(super) fn later(state: &AppState, at: FeedPosition, other: FeedPosition) -> FeedPosition {
    match received_order(state, at, other) {
        Some(Ordering::Less) => other,
        _ => at,
    }
}

impl App {
    /// Note that the Dispatch had no record at `key` at `at`. An answer from before one the app
    /// has taken says nothing new.
    pub(in crate::app) fn note_absence(&mut self, key: [u8; 32], at: FeedPosition) {
        let kept = self.absences.records.entry(key).or_insert(at);
        *kept = later(&self.state, at, *kept);
    }

    /// Note that a page of a listing of `collection` is current at `at`, as
    /// [`App::note_absence`].
    pub(in crate::app) fn note_listing(&mut self, collection: &str, at: FeedPosition) {
        let listings = &mut self.absences.listings;
        let kept = listings.entry(collection.to_owned()).or_insert(at);
        *kept = later(&self.state, at, *kept);
    }

    /// Forget what the feed has told every protocol by now.
    pub(in crate::app) fn forget_told_absences(&mut self) {
        let mut absences = std::mem::take(&mut self.absences);
        let names = self.protocols.names();
        let told: Vec<_> = names.iter().map(|name| self.told(name)).collect();
        let ahead = |at: &FeedPosition| {
            told.iter().any(|&(generation, seq)| {
                let told = FeedPosition { generation, seq };
                !matches!(
                    received_order(&self.state, *at, told),
                    Some(Ordering::Less | Ordering::Equal)
                )
            })
        };
        absences.records.retain(|_, at| ahead(at));
        absences.listings.retain(|_, at| ahead(at));
        self.absences = absences;
    }
}
