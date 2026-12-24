//! `GET /v1/{id}/records/{key}` and `GET /v1/{id}/records` (Dispatch wire 7.4.9): an own app
//! reads a shared record by key, or lists the current records of a collection, each as a
//! record view, and only those whose `read_scope` its certificate holds (3.1, 7.5). The
//! page of a list is shared with `GET /v1/{id}/claims` (7.4.8, [`ListRead`]).

use std::collections::BTreeMap;

use pubky_dispatch_core::{
    enc::{b64, unb64_array},
    records::AppCert,
};

use super::{
    AccountOutcome, Answer, PageRead, Service,
    batch::state::{HeldRecord, OpsState, record_view},
    store_error,
};
use crate::{
    http::error::{ApiError, ErrorCode},
    keys::ServiceSigner,
    store::{AccountTxn, SnapshotRead, StoredRecord},
};

/// Records or claims read from the snapshot at a time while a page is built: a view is under
/// 1 MiB (wire 7.1), so a read holds a few tens of MiB at most, whatever the page's `limit`.
const VIEWS_PER_READ: u64 = 32;

fn only_apps() -> ApiError {
    ApiError::new(
        ErrorCode::PermissionMissing,
        "7.4.9: apps read records; the signer doesn't",
    )
}

/// A record's view as JSON.
fn view_json(record: StoredRecord) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(&record_view(&HeldRecord::from(record)))
        .map_err(|_| ApiError::unavailable("7.6: a temporary failure"))
}

/// Where a list page starts and ends (wire 7.4.8, 7.4.9). Parameters the list doesn't define
/// are ignored, as at the feed (7.4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PageQuery {
    /// The key the page starts after.
    after: Option<[u8; 32]>,
    limit: u64,
}

impl PageQuery {
    /// Read the query of the list `section` defines; `max_limit` is `list_page` (9.2), the
    /// default and the most `limit` may name.
    ///
    /// # Errors
    ///
    /// `400` for a malformed `after`, or a `limit` that isn't an integer from 1 to
    /// `max_limit`.
    pub(super) fn parse(
        query: &BTreeMap<String, String>,
        max_limit: u64,
        section: &str,
    ) -> Result<Self, ApiError> {
        let after = query
            .get("after")
            .map(|text| unb64_array::<32>(text))
            .transpose()
            .map_err(|_| ApiError::bad_request(format!("{section}: after is a key, b64(32)")))?;
        let limit_range = || ApiError::bad_request(format!("{section}: limit is 1 to {max_limit}"));
        let limit = match query.get("limit") {
            None => max_limit,
            Some(text) => {
                if text.is_empty() || text.len() > 16 || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(limit_range());
                }
                text.parse::<u64>()
                    .ok()
                    .filter(|n| (1..=max_limit).contains(n))
                    .ok_or_else(limit_range)?
            }
        };
        Ok(Self { after, limit })
    }
}

/// The collection a list of records names, which it must (wire 7.4.9).
fn collection_of(query: &BTreeMap<String, String>) -> Result<[u8; 32], ApiError> {
    let collection = query
        .get("collection")
        .ok_or_else(|| ApiError::bad_request("7.4.9: collection is required"))?;
    unb64_array::<32>(collection)
        .map_err(|_| ApiError::bad_request("7.4.9: collection is a collection ID, b64(32)"))
}

/// What a list page shows.
#[derive(Debug)]
pub(super) enum Listed {
    /// The records of a collection that the reader may read.
    Records {
        collection: [u8; 32],
        /// The scopes of the reader's certificate, the one its request was checked against:
        /// the page shows the records whose `read_scope` they hold (3.1).
        scopes: Vec<String>,
    },
    /// The account's claims.
    Claims {
        /// The apps as of the request, for the claims' views.
        apps: Box<OpsState>,
        /// The time base: a claim that is due by it isn't shown (7.3).
        base_ms: u64,
        max_claim_age_ms: u64,
        /// The service time the views are of.
        time_ms: u64,
    },
}

impl Listed {
    /// The member of the answer that holds the views.
    fn member(&self) -> &'static str {
        match self {
            Self::Records { .. } => "records",
            Self::Claims { .. } => "claims",
        }
    }

    /// Up to `want` keys after `after`, in the list's order, each with its view as JSON.
    async fn read(
        &self,
        snapshot: &mut SnapshotRead,
        after: Option<&[u8; 32]>,
        want: u64,
    ) -> Result<Vec<([u8; 32], Vec<u8>)>, ApiError> {
        match self {
            Self::Records { collection, scopes } => {
                // A key has one text (wire 1.2), the one keys compare by.
                let after = after.map(|key| b64(key)).unwrap_or_default();
                snapshot
                    .readable_records(collection, scopes, &after, want)
                    .await
                    .map_err(|e| store_error(&e))?
                    .into_iter()
                    .map(|record| Ok((record.state.key, view_json(record)?)))
                    .collect()
            }
            Self::Claims {
                apps,
                base_ms,
                max_claim_age_ms,
                time_ms,
            } => {
                let current = |app: &[u8; 16]| apps.is_served(app);
                snapshot
                    .claims_after(after, *base_ms, *max_claim_age_ms, want)
                    .await
                    .map_err(|e| store_error(&e))?
                    .into_iter()
                    .map(|(key, claim)| {
                        serde_json::to_vec(&claim.view(&key, *time_ms, &current).to_value())
                            .map(|view| (key, view))
                            .map_err(|_| ApiError::unavailable("7.6: a temporary failure"))
                    })
                    .collect()
            }
        }
    }
}

/// A list page taken under the lock, whose views are read after it from the snapshot of
/// the state under it, so a long page holds no lock other requests wait for.
#[derive(Debug)]
pub(super) struct ListRead {
    snapshot: SnapshotRead,
    query: PageQuery,
    listed: Listed,
    /// `max_page_bytes` (9.2).
    budget: u64,
}

/// A page, built in key order from what the reader may read: it ends after `limit`
/// views, or before a view that would take the bytes of its views past the budget, its
/// first view shown whatever its size.
#[derive(Debug, Default)]
struct Page {
    views: Vec<Vec<u8>>,
    bytes: u64,
    last: Option<[u8; 32]>,
    /// The limit or the budget ended it, with a view left after it.
    cut: bool,
}

impl Page {
    /// Take `key`'s view unless the page ends before it; whether it did.
    fn take(&mut self, key: [u8; 32], view: Vec<u8>, limit: u64, budget: u64) -> bool {
        let size = u64::try_from(view.len()).unwrap_or(u64::MAX);
        let full = u64::try_from(self.views.len()).unwrap_or(u64::MAX) >= limit;
        if !self.views.is_empty() && (full || self.bytes.saturating_add(size) > budget) {
            self.cut = true;
            return false;
        }
        self.views.push(view);
        self.bytes = self.bytes.saturating_add(size);
        self.last = Some(key);
        true
    }

    /// `{ member: [...], "seq": int, "next": key | null }`: `next` is the last key of a page
    /// with more after it.
    fn body(self, member: &str, seq: u64) -> Vec<u8> {
        let mut out = format!("{{\"{member}\":[").into_bytes();
        for (i, view) in self.views.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.extend_from_slice(view);
        }
        out.extend_from_slice(format!("],\"seq\":{seq},\"next\":").as_bytes());
        match self.last.filter(|_| self.cut) {
            Some(key) => {
                out.push(b'"');
                out.extend_from_slice(b64(&key).as_bytes());
                out.push(b'"');
            }
            None => out.extend_from_slice(b"null"),
        }
        out.push(b'}');
        out
    }
}

impl Service {
    /// `GET /v1/{id}/records/{key}` (Dispatch wire 7.4.9) under the lock, for the own app
    /// `reader`: the record view of the key's current write, deleted or not. `404` for a key
    /// the service doesn't hold, never written or forgotten (6.2), and `403
    /// permission_missing` for a record whose `read_scope` the reader doesn't hold (3.1: a
    /// scope's name holds every sub-scope `<name>:<sub>`). A record is under 1 MiB, so it is
    /// read under the lock.
    pub(super) async fn get_record(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        reader: Option<&AppCert>,
        key: &str,
    ) -> Result<Answer, ApiError> {
        let reader = reader.ok_or_else(only_apps)?;
        let key = unb64_array::<32>(key)
            .map_err(|_| ApiError::bad_request("7.4.9: a record key is b64(32)"))?;
        let record = txn
            .records(&[key])
            .await
            .map_err(|e| store_error(&e))?
            .into_iter()
            .next()
            .ok_or_else(|| ApiError::not_found("7.4.9: no record at this key"))?;
        if !reader.holds_scope(&record.state.policy.read_scope) {
            return Err(ApiError::new(
                ErrorCode::PermissionMissing,
                "7.4.9: reading the record needs its read_scope",
            ));
        }
        let head = self
            .head(txn, signer)
            .await
            .ok_or_else(|| ApiError::unavailable("7.6: a temporary failure"))?;
        Ok(Answer::ok(view_json(record)?).with_head(Some(head)))
    }

    /// `GET /v1/{id}/records?collection=&after=&limit=` (Dispatch wire 7.4.9) under the lock,
    /// for the own app `reader`.
    pub(super) async fn list_records(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        reader: Option<&AppCert>,
        query: &BTreeMap<String, String>,
    ) -> Result<AccountOutcome, ApiError> {
        let reader = reader.ok_or_else(only_apps)?;
        let listed = Listed::Records {
            collection: collection_of(query)?,
            scopes: reader.scopes().to_vec(),
        };
        let query = PageQuery::parse(query, self.limits.list_page, "7.4.9")?;
        self.list(txn, signer, query, listed).await
    }

    /// The page `query` asks of `listed`, read after the lock ([`Service::list_body`]) from
    /// the snapshot this transaction exports under it: every write to the records and claims
    /// takes the account's lock, so the page is the state at the request's stamped service
    /// time.
    pub(super) async fn list(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        query: PageQuery,
        listed: Listed,
    ) -> Result<AccountOutcome, ApiError> {
        let head = self
            .head(txn, signer)
            .await
            .ok_or_else(|| ApiError::unavailable("7.6: a temporary failure"))?;
        let snapshot = txn.snapshot_read().map_err(|e| store_error(&e))?;
        Ok(AccountOutcome::page(
            PageRead::List(ListRead {
                snapshot,
                query,
                listed,
                budget: self.limits.max_page_bytes,
            }),
            head,
        ))
    }

    /// The page of `read` (Dispatch wire 7.4.8, 7.4.9): what it lists after its `after`, in key
    /// order, deleted records and claims that are due left out; and `seq`, the newest `seq` in
    /// the snapshot the page is read from.
    pub(super) async fn list_body(read: ListRead) -> Result<Vec<u8>, ApiError> {
        let ListRead {
            mut snapshot,
            query,
            listed,
            budget,
        } = read;
        snapshot.start().await;
        let mut after = query.after;
        let mut page = Page::default();
        'page: loop {
            let taken = u64::try_from(page.views.len()).unwrap_or(u64::MAX);
            // One past the limit, so a full page knows whether a view follows it.
            let want = query
                .limit
                .saturating_sub(taken)
                .saturating_add(1)
                .min(VIEWS_PER_READ);
            let views = listed.read(&mut snapshot, after.as_ref(), want).await?;
            let read = u64::try_from(views.len()).unwrap_or(u64::MAX);
            for (key, view) in views {
                after = Some(key);
                if !page.take(key, view, query.limit, budget) {
                    break 'page;
                }
            }
            if read < want {
                break;
            }
        }
        let seq = snapshot.last_seq().await.map_err(|e| store_error(&e))?;
        snapshot.finish().await.map_err(|e| store_error(&e))?;
        Ok(page.body(listed.member(), seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn test_records_query_bounds() {
        let collection = b64(&[7; 32]);
        assert_eq!(
            collection_of(&query(&[("collection", &collection)])).expect("collection"),
            [7; 32]
        );
        for bad in [query(&[]), query(&[("collection", "not-a-key")])] {
            let refused = collection_of(&bad).expect_err("refused");
            assert_eq!(refused.code, ErrorCode::BadRequest, "{bad:?}");
        }
        let parsed = PageQuery::parse(&query(&[]), 1000, "7.4.9").expect("no parameter");
        assert_eq!((parsed.after, parsed.limit), (None, 1000));
        let after = b64(&[9; 32]);
        let parsed = PageQuery::parse(&query(&[("after", &after), ("limit", "1")]), 1000, "7.4.9")
            .expect("every parameter");
        assert_eq!((parsed.after, parsed.limit), (Some([9; 32]), 1));
        for bad in [
            query(&[("after", "")]),
            query(&[("limit", "0")]),
            query(&[("limit", "1001")]),
            query(&[("limit", "+5")]),
        ] {
            let refused = PageQuery::parse(&bad, 1000, "7.4.9").expect_err("refused");
            assert_eq!(refused.code, ErrorCode::BadRequest, "{bad:?}");
        }
    }

    #[test]
    fn test_records_page_ends_by_limit_or_budget_with_its_first_view() {
        // The first view is shown whatever its size.
        let mut page = Page::default();
        assert!(page.take([1; 32], vec![b'x'; 10], 5, 4));
        assert!(!page.take([2; 32], vec![b'x'; 1], 5, 4));
        assert_eq!(page.views.len(), 1);
        let body = String::from_utf8(page.body("records", 3)).expect("utf-8");
        assert_eq!(
            body,
            format!(
                "{{\"records\":[xxxxxxxxxx],\"seq\":3,\"next\":\"{}\"}}",
                b64(&[1; 32])
            )
        );
        // Views up to the budget exactly fit; the limit ends a page too.
        let mut page = Page::default();
        assert!(page.take([1; 32], b"ab".to_vec(), 2, 4));
        assert!(page.take([2; 32], b"cd".to_vec(), 2, 4));
        assert!(!page.take([3; 32], b"e".to_vec(), 2, 100));
        assert!(page.cut);
        // A page that ran out of records has no next.
        let mut page = Page::default();
        assert!(page.take([1; 32], b"{}".to_vec(), 2, 100));
        let body = String::from_utf8(page.body("claims", 0)).expect("utf-8");
        assert_eq!(body, "{\"claims\":[{}],\"seq\":0,\"next\":null}");
    }
}
