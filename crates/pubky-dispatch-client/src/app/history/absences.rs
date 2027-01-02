//! What reads ahead of the feed didn't find at the Dispatch.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use super::super::FeedPosition;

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
        collection: &str,
        key: &[u8; 32],
        order: impl FnOnce(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) -> Option<FeedPosition> {
        let read = self.of_key(key);
        let listed = self.listings.get(collection).copied();
        match (read, listed) {
            (Some(read), Some(listed)) => Some(later(read, listed, order)),
            (read, listed) => read.or(listed),
        }
    }

    pub(in crate::app) fn of_key(&self, key: &[u8; 32]) -> Option<FeedPosition> {
        self.records.get(key).copied()
    }

    /// Note that the Dispatch had no record at `key` at `at`. An answer from before one the app
    /// has taken says nothing new.
    pub(super) fn note_record(
        &mut self,
        key: [u8; 32],
        at: FeedPosition,
        order: impl FnOnce(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        let kept = self.records.entry(key).or_insert(at);
        *kept = later(at, *kept, order);
    }

    /// Note that a page of a listing of `collection` is current at `at`, as
    /// [`Absences::note_record`].
    pub(super) fn note_listing(
        &mut self,
        collection: &str,
        at: FeedPosition,
        order: impl FnOnce(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        let kept = self.listings.entry(collection.to_owned()).or_insert(at);
        *kept = later(at, *kept, order);
    }

    /// Forget every recorded absence and listing that all `told` positions have reached.
    pub(super) fn forget_told(
        &mut self,
        told: &[FeedPosition],
        order: impl Fn(FeedPosition, FeedPosition) -> Option<Ordering>,
    ) {
        let ahead = |at: &FeedPosition| {
            told.iter()
                .any(|&told| !matches!(order(*at, told), Some(Ordering::Less | Ordering::Equal)))
        };
        self.records.retain(|_, at| ahead(at));
        self.listings.retain(|_, at| ahead(at));
    }
}

/// The later of two positions, `at` where their order can't be told.
pub(super) fn later(
    at: FeedPosition,
    other: FeedPosition,
    order: impl FnOnce(FeedPosition, FeedPosition) -> Option<Ordering>,
) -> FeedPosition {
    match order(at, other) {
        Some(Ordering::Less) => other,
        Some(Ordering::Equal | Ordering::Greater) | None => at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partial_order(a: FeedPosition, b: FeedPosition) -> Option<Ordering> {
        (a.generation == b.generation).then(|| a.seq.cmp(&b.seq))
    }

    #[test]
    fn test_absences_note_of_and_forget_told_honor_partial_feed_order() {
        let pos = |generation, seq| FeedPosition { generation, seq };
        let key = [0x11; 32];
        let mut absences = Absences::default();

        // Older observations never regress a newer recorded absence; incomparable ones take `at`.
        absences.note_record(key, pos(1, 10), partial_order);
        absences.note_record(key, pos(1, 5), partial_order);
        assert_eq!(absences.of_key(&key), Some(pos(1, 10)));

        // Listing newer than read wins; incomparable listing yields to the read's position.
        absences.note_listing("items", pos(1, 15), partial_order);
        assert_eq!(absences.of("items", &key, partial_order), Some(pos(1, 15)));
        absences.note_listing("items", pos(2, 1), partial_order);
        assert_eq!(absences.of("items", &key, partial_order), Some(pos(1, 10)));

        // `forget_told` drops entries reached by every protocol and retains ahead/incomparable ones.
        absences.forget_told(&[pos(1, 10), pos(1, 12)], partial_order);
        assert_eq!(absences.of_key(&key), None);
        assert_eq!(absences.of("items", &key, partial_order), Some(pos(2, 1)));
    }
}
