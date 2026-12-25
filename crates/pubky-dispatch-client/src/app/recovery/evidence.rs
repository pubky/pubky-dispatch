//! The pages the evidence after a provider loss goes in, each a request of its own (Dispatch
//! spec 12.6 step 3, Dispatch wire 7.4.14).

use std::collections::{BTreeMap, VecDeque};

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::claims::ClaimView;
use pubky_dispatch_core::enc::{b64, hash};
use pubky_dispatch_core::sig::SignedDoc;

use super::inventory::Details;
use crate::client::answers::{RecoveryUpload, UploadedOp};

/// The size of a page. A slow uplink has to get it through within the 40 s of a bulk call,
/// however much evidence there is: the client's timeouts take a mebibyte in 30 s as the
/// slowest they allow for ([`crate::transport::http::HttpConfig`]).
const PAGE_BYTES: usize = 1 << 20;

/// Each page has room for this part of the evidence, if that is more than [`PAGE_BYTES`] and
/// the request cap allows it. Two pages in a row always hold more than one has room for, so
/// at most twice as many go. An app has 60 uploads an hour (Dispatch wire 9.4), and until its
/// evidence is up it writes nothing: what is left of the hour is for its lists and for what
/// is sent again.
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
        for bytes in [doc.body.len(), doc.sig.len(), 32] {
            self.bytes = self.bytes.saturating_add(bytes);
        }
        self.hash = hash(&[&self.hash[..], doc.body.as_bytes(), doc.sig.as_bytes()].concat());
    }
}

/// Evidence by the object it is about: a claim's key, or what a proof names (Dispatch wire
/// 6.5). The service merges each record and each claim by itself, and what comes of a claim
/// can depend on the order its evidence arrives in. So no page divides an object's evidence,
/// and the pages leave the state one upload of all of it does (Dispatch wire 7.4.14).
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

    /// Add a proof kept beside the operations, to what it proves: for a claim, the key its
    /// view holds, by which the service merges it.
    pub(super) fn proof(&mut self, proof: SignedDoc) {
        let (object, claim) = TransitionProof::peek(&proof).map_or_else(
            |_| Default::default(),
            |proof| {
                let body = proof.body();
                match ClaimView::from_value(&body.state) {
                    Ok(view) => (b64(&view.claim_key), true),
                    Err(_) => (body.object.clone(), false),
                }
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
        // What a page holds beside the objects takes at most this.
        let frame = first.to_json().len();
        let cap = cap.saturating_sub(frame);
        // An object over the cap never goes, so it doesn't make the others' pages larger.
        let sizes = self.0.values().map(|group| group.bytes);
        let total = sizes
            .filter(|bytes| *bytes <= cap)
            .fold(0, usize::saturating_add);
        let room = (total / PAGES)
            .max(PAGE_BYTES.saturating_sub(frame))
            .min(cap);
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
    use pubky_dispatch_core::chain::{ChainTip, ItemType, ProofBody, ProofState};
    use pubky_dispatch_core::claims::ClaimStatus;
    use pubky_dispatch_core::ops::BatchRef;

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
    fn test_evidence_pages_send_a_proof_with_the_claim_its_view_names() {
        // As a lost service could sign it: its `object` names another claim than its view.
        let view = ClaimView {
            claim_key: [5; 32],
            status: ClaimStatus::Free,
            owner: None,
            attempt_id: None,
            step: 1,
            attempts: Vec::new(),
            tombstone: false,
            deadline: None,
            divergent: false,
            next_possibly_duplicate: false,
            rebuilt: false,
        };
        let tip = ChainTip {
            generation: 1,
            seq: 0,
            chain_hash: [0; 32],
        };
        let batch = BatchRef {
            id: [2; 16],
            count: 1,
        };
        let (stub, _) = tip
            .append(1, 1_000, ItemType::Op, [1; 32], Some(batch))
            .unwrap();
        let state = ProofState::Claim(view.to_value());
        let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let body = ProofBody::new(stub, b64(&[6; 32]), &state);
        let proof = TransitionProof::sign(&key, &[4; 32], body).unwrap();

        // The claim of the view fills its page, so nothing else goes there by its size alone.
        let (other, claim) = (b64(&[6; 32]), b64(&[5; 32]));
        let mut evidence = evidence(&[
            (other.as_str(), true, 400_000),
            (claim.as_str(), true, 790_000),
        ]);
        evidence.proof(proof.signed().clone());
        let pages = pages(evidence, None);
        assert_eq!(numbers(&pages), [[0], [1]]);
        let proofs: Vec<usize> = pages
            .pages
            .iter()
            .map(|page| page.upload.proofs.len())
            .collect();
        assert_eq!(proofs, [0, 1]);
    }

    #[test]
    fn test_evidence_pages_dont_grow_for_an_object_over_the_cap() {
        let of = [
            ("a", false, 500_000),
            ("b", false, 500_000),
            ("c", false, 30 << 20),
        ];
        let pages = evidence(&of).pages(first(), [9; 32], None, 2 << 20);
        assert_eq!(numbers(&pages), [[0], [1], [2]]);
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
            assert!(pages.pages.len() <= 2 * PAGES, "{}", pages.pages.len());
            for page in &pages.pages {
                assert!(page.upload.to_json().len() <= CAP);
            }
            assert_eq!(numbers(&pages).concat().len(), count);
        }
    }

    #[test]
    fn test_evidence_pages_stay_few_beside_a_large_identity() {
        // An `identity.json` of 256 KiB goes with each page, and takes none of the room that
        // keeps them few: two of these objects fit as soon as 50 need it.
        for (count, expected) in [(49, 49), (50, 25), (65, 33)] {
            let objects: Vec<String> = (0..count).map(|n| format!("{n:03}")).collect();
            let of: Vec<(&str, bool, usize)> = objects
                .iter()
                .map(|object| (object.as_str(), false, 302_000))
                .collect();
            let first = RecoveryUpload {
                lost_identity: Some(doc(0, 196_000)),
                ..RecoveryUpload::default()
            };
            let pages = evidence(&of).pages(first, [9; 32], None, CAP);
            assert_eq!(pages.pages.len(), expected);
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
