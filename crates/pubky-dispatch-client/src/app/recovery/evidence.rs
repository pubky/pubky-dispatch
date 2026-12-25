//! The pages the evidence after a provider loss goes in, each a request of its own (Dispatch
//! spec 12.6 step 3, Dispatch wire 7.4.14).

use std::collections::{BTreeMap, VecDeque};

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::claims::ClaimView;
use pubky_dispatch_core::enc::hash;
use pubky_dispatch_core::sig::SignedDoc;

use super::inventory::Details;
use crate::client::answers::{RecoveryUpload, UploadedOp};

/// The size of a page. A slow uplink has to get it through within the 40 s of a bulk call,
/// however much evidence there is: the client's timeouts take a mebibyte in 30 s as the
/// slowest they allow for ([`crate::transport::http::HttpConfig`]).
const PAGE_BYTES: usize = 1 << 20;

/// How many full pages of [`PAGE_BYTES`] there are at most; more evidence goes in larger ones.
/// Two pages in a row always hold more than one full page, so there are at most about twice as
/// many. An app has 60 uploads an hour (Dispatch wire 9.4), and until its evidence is up it
/// writes nothing: what is left of the hour is for its lists and for what is sent again.
const PAGES: usize = 25;

/// The evidence about one record or one claim, in the order it was read.
#[derive(Default)]
struct Group {
    upload: RecoveryUpload,
    claim: bool,
    /// At most what it takes in a request.
    bytes: usize,
    /// A hash of its documents, in order.
    hash: [u8; 32],
}

impl Group {
    fn count(&mut self, doc: &SignedDoc) {
        // The JSON around a document is shorter than 32 bytes, and base64url needs no escapes.
        self.bytes += doc.body.len() + doc.sig.len() + 32;
        self.hash = hash(&[&self.hash[..], doc.body.as_bytes(), doc.sig.as_bytes()].concat());
    }
}

/// Evidence by the object it is about, as a proof names it (Dispatch wire 6.5). The service
/// merges each record and each claim by itself, and what comes of a claim can depend on the
/// order its evidence arrives in. So no page divides an object's evidence, and the pages
/// leave the state one upload of all of it does (Dispatch wire 7.4.14).
#[derive(Default)]
pub(super) struct Evidence(BTreeMap<String, Group>);

impl Evidence {
    /// Add an operation on `object`: a claim's entry, or a record's write.
    pub(super) fn op(&mut self, object: String, claim: bool, op: UploadedOp) {
        let group = self.0.entry(object).or_default();
        for doc in [Some(&op.op), Some(&op.cert), op.proof.as_ref()] {
            doc.into_iter().for_each(|doc| group.count(doc));
        }
        group.claim |= claim;
        if claim {
            group.upload.claims.push(op);
        } else {
            group.upload.records.push(op);
        }
    }

    /// Add a proof kept beside the operations, to what it proves.
    pub(super) fn proof(&mut self, proof: SignedDoc) {
        let (object, claim) = TransitionProof::peek(&proof).map_or_else(
            |_| Default::default(),
            |proof| {
                let body = proof.body();
                (
                    body.object.clone(),
                    ClaimView::from_value(&body.state).is_ok(),
                )
            },
        );
        let group = self.0.entry(object).or_default();
        group.count(&proof);
        group.claim |= claim;
        group.upload.proofs.push(proof);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The pages after the place `sent`, each at most `cap` bytes unless one object's
    /// evidence takes more. The claims go first, then the rest, each from small to large, so
    /// an upload cut off has brought what refuses a second attempt, and the most objects.
    /// `first` holds what isn't about one object: the lost generation's document goes with
    /// every page, since no proof counts without it, and the head with the first.
    ///
    /// A place is a hash of everything up to it, `start` included. When what the app holds
    /// before `sent` is no longer what it sent, no place matches: the pages start over, so
    /// nothing is left out, and what goes twice merges nothing new (Dispatch wire 7.4.14).
    pub(super) fn pages(
        self,
        first: RecoveryUpload,
        start: [u8; 32],
        sent: Option<[u8; 32]>,
        cap: usize,
    ) -> Pages {
        let total: usize = self.0.values().map(|group| group.bytes).sum();
        let room = (total / PAGES)
            .max(PAGE_BYTES)
            .min(cap)
            .saturating_sub(first.to_json().len());
        let mut groups: Vec<Group> = self.0.into_values().collect();
        // Stable: of one size, in the objects' order.
        groups.sort_by_key(|group| (!group.claim, group.bytes));
        let mut place = start;
        let groups: Vec<([u8; 32], Group)> = groups
            .into_iter()
            .map(|group| {
                place = hash(&[place, group.hash].concat());
                (place, group)
            })
            .collect();
        let done = sent.and_then(|sent| {
            std::iter::once(start)
                .chain(groups.iter().map(|(place, _)| *place))
                .position(|place| place == sent)
        });
        let RecoveryUpload {
            lost_identity,
            heads,
            ..
        } = first;
        let mut pages = VecDeque::new();
        let mut left = 0;
        if done.is_none() && !heads.is_empty() {
            pages.push_back(Page {
                upload: RecoveryUpload {
                    lost_identity: lost_identity.clone(),
                    heads,
                    ..RecoveryUpload::default()
                },
                place: start,
            });
            left = room;
        }
        for (place, group) in groups.into_iter().skip(done.unwrap_or(0)) {
            if group.bytes > left {
                pages.push_back(Page {
                    upload: RecoveryUpload {
                        lost_identity: lost_identity.clone(),
                        ..RecoveryUpload::default()
                    },
                    place,
                });
                left = room;
            }
            left = left.saturating_sub(group.bytes);
            if let Some(page) = pages.back_mut() {
                page.upload.records.extend(group.upload.records);
                page.upload.claims.extend(group.upload.claims);
                page.upload.proofs.extend(group.upload.proofs);
                page.place = place;
            }
        }
        Pages {
            pages,
            resumed: done.is_some(),
            details: None,
        }
    }
}

/// One upload of evidence.
pub(super) struct Page {
    pub(super) upload: RecoveryUpload,
    /// The place the upload has reached once this page is answered.
    pub(super) place: [u8; 32],
}

/// What is left to send of one reading of the evidence.
pub(super) struct Pages {
    pub(super) pages: VecDeque<Page>,
    /// Whether they go on after a place reached before.
    pub(super) resumed: bool,
    /// What a host that keeps the inputs gets beside each page.
    pub(super) details: Option<Details>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: usize = 16 << 20;

    fn doc(n: usize, bytes: usize) -> SignedDoc {
        let mut body = n.to_be_bytes().to_vec();
        body.resize(bytes.max(8), 7);
        SignedDoc::from_parts(&body, &[1; 64])
    }

    fn op(n: usize, bytes: usize) -> UploadedOp {
        UploadedOp {
            op: doc(n, bytes),
            cert: doc(0, 300),
            proof: Some(doc(n, 400)),
        }
    }

    /// Evidence of `(object, claim, bytes)`, each an operation numbered by its place.
    fn evidence(of: &[(&str, bool, usize)]) -> Evidence {
        let mut evidence = Evidence::default();
        for (n, (object, claim, bytes)) in of.iter().enumerate() {
            evidence.op((*object).to_owned(), *claim, op(n, *bytes));
        }
        evidence
    }

    fn first() -> RecoveryUpload {
        RecoveryUpload {
            lost_identity: Some(doc(0, 2_000)),
            ..RecoveryUpload::default()
        }
    }

    fn pages(evidence: Evidence, sent: Option<[u8; 32]>) -> Pages {
        evidence.pages(first(), [9; 32], sent, CAP)
    }

    /// The numbers of the operations each page carries, its claims first.
    fn numbers(pages: &Pages) -> Vec<Vec<usize>> {
        let number = |op: &UploadedOp| {
            let body = op.op.body_bytes().unwrap();
            usize::from_be_bytes(body[..8].try_into().unwrap())
        };
        pages
            .pages
            .iter()
            .map(|page| {
                let ops = page.upload.claims.iter().chain(&page.upload.records);
                ops.map(number).collect()
            })
            .collect()
    }

    #[test]
    fn test_evidence_pages_hold_small_evidence_in_one() {
        let pages = pages(evidence(&[("a", false, 900), ("b", true, 900)]), None);
        assert_eq!(numbers(&pages), [[1, 0]]);
        assert!(!pages.resumed);
    }

    #[test]
    fn test_evidence_pages_never_divide_an_object() {
        // By size alone the second entry of `claim` and of `record` would go elsewhere.
        let evidence = evidence(&[
            ("claim", true, 200),
            ("other claim", true, 400_000),
            ("claim", true, 500_000),
            ("record", false, 200),
            ("other record", false, 400_000),
            ("record", false, 500_000),
        ]);
        assert_eq!(
            numbers(&pages(evidence, None)),
            [vec![1], vec![0, 2], vec![4], vec![3, 5]]
        );
    }

    #[test]
    fn test_evidence_pages_send_claims_first_and_small_before_large() {
        let evidence = evidence(&[
            ("a", false, 700_000),
            ("b", false, 300),
            ("c", true, 700_000),
            ("d", true, 300),
        ]);
        assert_eq!(numbers(&pages(evidence, None)), [vec![3, 2, 1], vec![0]]);
    }

    #[test]
    fn test_evidence_pages_fit_and_name_the_lost_generation() {
        let of: Vec<(String, usize)> = (0..60)
            .map(|n| (format!("record {n}"), 1_000 + n * 1_500))
            .collect();
        let of: Vec<(&str, bool, usize)> = of
            .iter()
            .map(|(object, bytes)| (object.as_str(), false, *bytes))
            .collect();
        let pages = pages(evidence(&of), None);
        assert!(pages.pages.len() > 2);
        for page in &pages.pages {
            assert!(page.upload.to_json().len() <= PAGE_BYTES);
            assert_eq!(page.upload.lost_identity, first().lost_identity);
        }
        assert_eq!(
            numbers(&pages).concat(),
            (0..60).collect::<Vec<_>>(),
            "each once"
        );
    }

    #[test]
    fn test_evidence_pages_go_on_after_the_place_sent() {
        let of = [
            ("a", true, 700_000),
            ("b", false, 700_000),
            ("c", false, 800_000),
        ];
        let all = pages(evidence(&of), None);
        assert_eq!(numbers(&all), [[0], [1], [2]]);
        for (n, page) in all.pages.iter().enumerate() {
            let left = pages(evidence(&of), Some(page.place));
            assert!(left.resumed);
            assert_eq!(numbers(&left), numbers(&all)[n + 1..]);
        }
    }

    #[test]
    fn test_evidence_pages_start_over_when_what_was_sent_changed() {
        let of = [("a", false, 700_000), ("b", false, 800_000)];
        let place = pages(evidence(&of), None).pages[0].place;
        // An operation more on the object already sent; what comes later may change.
        let mut changed = evidence(&of);
        changed.op("a".to_owned(), false, op(7, 300));
        let over = pages(changed, Some(place));
        assert!(!over.resumed);
        assert_eq!(numbers(&over), [vec![0, 7], vec![1]]);
        let mut later = evidence(&of);
        later.op("b".to_owned(), false, op(7, 300));
        let left = pages(later, Some(place));
        assert!(left.resumed);
        assert_eq!(numbers(&left), [[1, 7]]);
        // The rest of the request changed: another document of the lost generation.
        assert!(
            !evidence(&of)
                .pages(first(), [8; 32], Some(place), CAP)
                .resumed
        );
    }

    #[test]
    fn test_evidence_pages_grow_so_that_an_hour_takes_them() {
        // Objects just over half a page waste the most.
        for (count, bytes) in [(49, 400_000), (120, 400_000), (400, 100_000)] {
            let objects: Vec<String> = (0..count).map(|n| format!("{n:03}")).collect();
            let of: Vec<(&str, bool, usize)> = objects
                .iter()
                .map(|object| (object.as_str(), false, bytes))
                .collect();
            let pages = pages(evidence(&of), None);
            assert!(pages.pages.len() < 55, "{}", pages.pages.len());
            for page in &pages.pages {
                assert!(page.upload.to_json().len() <= CAP);
            }
            assert_eq!(numbers(&pages).concat().len(), count);
        }
    }

    #[test]
    fn test_evidence_pages_send_an_object_over_a_page_alone() {
        let pages = pages(
            evidence(&[("a", false, 300), ("b", false, 2 << 20), ("c", true, 300)]),
            None,
        );
        assert_eq!(numbers(&pages), [vec![2, 0], vec![1]]);
    }
}
