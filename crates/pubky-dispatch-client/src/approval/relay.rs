//! What the app's side asks of its host, and the checks on every answer (Dispatch wire 3.10.1).

use std::pin::pin;
use std::time::{Duration, UNIX_EPOCH};

use futures_util::future::{Either, select};
use url::Url;

use super::{Error, PART};
use crate::transport::{BoxFuture, Header, header_value};

/// The host's HTTP, timer and clock for reading and deleting approval messages.
/// Every [`InboxHttp`](super::InboxHttp) is one. A host without reqwest, such as a
/// browser page, implements this trait.
///
/// The URL of a request names a secret channel. Whoever learns it can read or delete the
/// message. An implementation must:
///
/// - Follow no redirect. Fail the request instead. In a browser, use `redirect: "error"`. Do
///   not follow a redirect and check the final URL later: the target has the channel by then.
/// - Send no credentials and no referrer, and use no cache. In a browser, use
///   `credentials: "omit"`, `referrerPolicy: "no-referrer"` and `cache: "no-store"`.
/// - Contact only relays the host approves, over HTTPS in production.
/// - Keep the URL out of logs and errors.
/// - Abort the request when the future of [`send`](Self::send) or the body is dropped.
///   A call that runs out of time drops them.
pub trait InboxRelay: Sync {
    /// Send one request without a body and return the answer, whatever its status.
    /// Return as soon as the headers are there. The caller sets the deadline.
    ///
    /// # Errors
    ///
    /// Return [`Error::Timeout`] if the host's own time limit ends the request,
    /// [`Error::InvalidInbox`] for a relay the host never contacts, or
    /// [`Error::Unavailable`] for any other failure, a redirect included.
    fn send(&self, request: RelayRequest) -> BoxFuture<'_, Result<RelayResponse, Error>>;

    /// A timer that ends after `ms` milliseconds. Limit `ms` to what the platform's timer
    /// takes: in a browser, `setTimeout` fires at once above 2^31 - 1.
    fn sleep(&self, ms: u64) -> BoxFuture<'_, ()>;

    /// The current wall time in Unix milliseconds. It turns a date in `Retry-After`
    /// into a delay.
    fn now_ms(&self) -> u64;
}

/// One request to the relay. It has no `Debug`, since its URL is secret.
pub struct RelayRequest {
    method: &'static str,
    url: Url,
}

impl RelayRequest {
    /// The method, in upper case: `GET` or `DELETE`.
    pub fn method(&self) -> &str {
        self.method
    }

    /// The URL to request, exactly as given. Never log it.
    pub fn url(&self) -> &Url {
        &self.url
    }
}

/// The relay's answer, not yet checked. It has no `Debug`, since its URL is secret.
pub struct RelayResponse {
    /// The HTTP status.
    pub status: u16,
    /// The URL that answered, as the platform reports it. An answer from any URL but the
    /// requested one is refused, an empty one included. Never fill in the requested URL
    /// without checking it.
    pub url: String,
    /// The headers the host can read. A value that isn't text stays in the list, with the
    /// unreadable bytes replaced, so it isn't taken for a missing header. If the host
    /// decodes a compressed body, leave out its `content-length`.
    pub headers: Vec<Header>,
    /// The body, not yet read.
    pub body: Box<dyn RelayBody>,
}

/// Reads the body of one answer.
pub trait RelayBody: Send {
    /// The next bytes of the body, or `None` at its end. Hand over the bytes as they
    /// arrive. Do not collect the body first: the caller stops at its size limit.
    ///
    /// # Errors
    ///
    /// As for [`InboxRelay::send`].
    fn chunk(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, Error>>;
}

/// Runs `work` until the host's timer ends, then drops it and returns `None`.
pub(super) async fn within<T>(
    host: &(impl InboxRelay + ?Sized),
    limit: Duration,
    work: impl Future<Output = T>,
) -> Option<T> {
    let ms = u64::try_from(limit.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
    let work = pin!(work);
    // The work is polled first, so work that is done wins over a timer that ended.
    match select(work, host.sleep(ms)).await {
        Either::Left((done, _)) => Some(done),
        Either::Right(_) => None,
    }
}

fn retry_after(headers: &[Header], now_ms: u64) -> Option<Duration> {
    let value = header_value(headers, "retry-after")?.trim_matches([' ', '\t']);
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    let since_epoch = date.duration_since(UNIX_EPOCH).unwrap_or_default();
    Some(since_epoch.saturating_sub(Duration::from_millis(now_ms)))
}

pub(super) fn check_status(
    method: &str,
    status: u16,
    headers: &[Header],
    now_ms: u64,
) -> Result<(), Error> {
    match (method, status) {
        ("GET", 200) | ("DELETE", 404) => Ok(()),
        ("GET", 408) => Err(Error::Timeout),
        (_, 200..=299) if method != "GET" => Ok(()),
        _ => Err(Error::Server {
            status,
            retry_after: retry_after(headers, now_ms),
        }),
    }
}

async fn send(
    host: &(impl InboxRelay + ?Sized),
    method: &'static str,
    url: Url,
) -> Result<RelayResponse, Error> {
    let requested = url.clone();
    let response = host.send(RelayRequest { method, url }).await?;
    if response.url != requested.as_str() {
        return Err(Error::Unavailable);
    }
    check_status(method, response.status, &response.headers, host.now_ms())?;
    Ok(response)
}

fn declared_length(headers: &[Header]) -> Option<u64> {
    header_value(headers, "content-length")?.trim().parse().ok()
}

// Content-Length can be absent. Check each chunk before copying any of it.
fn append(body: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), Error> {
    if chunk.len() > limit.saturating_sub(body.len()) {
        return Err(Error::Oversized { limit });
    }
    body.extend_from_slice(chunk);
    Ok(())
}

pub(super) async fn get(
    host: &(impl InboxRelay + ?Sized),
    url: Url,
    limit: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let limit = limit.min(PART);
    let read = async {
        let mut response = send(host, "GET", url).await?;
        if declared_length(&response.headers).is_some_and(|len| len > limit as u64) {
            return Err(Error::Oversized { limit });
        }
        let mut body = Vec::with_capacity(limit);
        while let Some(chunk) = response.body.chunk().await? {
            append(&mut body, &chunk, limit)?;
        }
        Ok(body)
    };
    // A timeout anywhere in a read leaves the message pending, even after
    // some bytes arrived. Writes must report timeouts to the caller.
    match read.await {
        Ok(body) => Ok(Some(body)),
        Err(Error::Timeout) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) async fn delete(host: &(impl InboxRelay + ?Sized), url: Url) -> Result<(), Error> {
    send(host, "DELETE", url).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::future::{pending, poll_fn, ready};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::Poll;

    use super::*;
    use crate::approval::{Inbox, PARALLEL, Receipt};

    /// Long enough that no test's timer is meant to end it.
    const WAIT: Duration = Duration::from_secs(30);

    /// What a [`Fake`] answers. `None` keeps the request open.
    type Answer = Box<dyn Fn(&RelayRequest) -> Option<RelayResponse> + Send + Sync>;

    /// A host without reqwest or Tokio. Its timer ends once a request stays open.
    struct Fake {
        answer: Answer,
        /// Requests kept open and not yet dropped.
        open: AtomicUsize,
        /// The most requests ever open at once.
        most_open: AtomicUsize,
        slept_ms: AtomicU64,
    }

    struct Open<'a>(&'a AtomicUsize);

    impl Drop for Open<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl Fake {
        fn new(
            answer: impl Fn(&RelayRequest) -> Option<RelayResponse> + Send + Sync + 'static,
        ) -> Self {
            Self {
                answer: Box::new(answer),
                open: AtomicUsize::new(0),
                most_open: AtomicUsize::new(0),
                slept_ms: AtomicU64::new(0),
            }
        }
    }

    impl InboxRelay for Fake {
        fn send(&self, request: RelayRequest) -> BoxFuture<'_, Result<RelayResponse, Error>> {
            Box::pin(async move {
                if let Some(response) = (self.answer)(&request) {
                    return Ok(response);
                }
                let open = self.open.fetch_add(1, Ordering::Relaxed) + 1;
                self.most_open.fetch_max(open, Ordering::Relaxed);
                let _open = Open(&self.open);
                pending().await
            })
        }

        fn sleep(&self, ms: u64) -> BoxFuture<'_, ()> {
            self.slept_ms.store(ms, Ordering::Relaxed);
            Box::pin(poll_fn(|cx| {
                if self.open.load(Ordering::Relaxed) > 0 {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }))
        }

        fn now_ms(&self) -> u64 {
            2_000
        }
    }

    struct Chunks(VecDeque<Vec<u8>>);

    impl RelayBody for Chunks {
        fn chunk(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, Error>> {
            Box::pin(ready(Ok(self.0.pop_front())))
        }
    }

    fn answer(request: &RelayRequest, status: u16, chunks: &[&[u8]]) -> RelayResponse {
        RelayResponse {
            status,
            url: request.url().as_str().to_owned(),
            headers: Vec::new(),
            body: Box::new(Chunks(chunks.iter().map(|chunk| chunk.to_vec()).collect())),
        }
    }

    fn inbox() -> Inbox {
        Inbox::new(Url::parse("https://relay.example/inbox").unwrap(), [5; 32]).unwrap()
    }

    /// Every message of `claim` by URL, as the signer posts them.
    async fn messages(claim: &[u8]) -> HashMap<String, Vec<u8>> {
        let inbox = inbox();
        let posted = Mutex::new(HashMap::new());
        inbox
            .upload(&inbox.seal(claim).unwrap(), |url, bytes| {
                posted.lock().unwrap().insert(url.into(), bytes);
                ready(Ok(()))
            })
            .await
            .unwrap();
        posted.into_inner().unwrap()
    }

    /// The receipt of `claim`, read from a relay that keeps it.
    async fn receipt(claim: &[u8]) -> Receipt {
        let messages = messages(claim).await;
        let host = Fake::new(move |request| {
            Some(answer(request, 200, &[&messages[request.url().as_str()]]))
        });
        let read = inbox().read(&host, WAIT).await;
        read.unwrap().unwrap().receipt
    }

    fn refused(status: u16) -> Error {
        Error::Server {
            status,
            retry_after: None,
        }
    }

    fn assert_send<T: Send>(work: T) -> T {
        work
    }

    #[tokio::test]
    async fn test_inbox_host_round_trip_with_restored_receipt() {
        let claim = vec![7; PART * 2];
        let kept = Arc::new(Mutex::new(messages(&claim).await));
        let count = kept.lock().unwrap().len();
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let (relay, log) = (kept.clone(), deleted.clone());
        let fake = Fake::new(move |request| {
            let url = request.url().as_str();
            let mut kept = relay.lock().unwrap();
            if request.method() == "GET" {
                let (head, tail) = kept[url].split_at(10);
                return Some(answer(request, 200, &[head, tail]));
            }
            assert_eq!(request.method(), "DELETE");
            log.lock().unwrap().push(url.to_owned());
            kept.remove(url).unwrap();
            Some(answer(request, 204, &[]))
        });
        let host: &dyn InboxRelay = &fake;

        let read = assert_send(inbox().read(host, WAIT)).await;
        let delivery = read.unwrap().unwrap();
        assert_eq!(delivery.claim, claim);
        assert_eq!(kept.lock().unwrap().len(), count);

        let saved = serde_json::to_vec(&delivery.receipt).unwrap();
        let mut restored: Receipt = serde_json::from_slice(&saved).unwrap();
        let done = assert_send(inbox().acknowledge(host, &mut restored)).await;
        assert_eq!(done, Ok(()));
        assert!(kept.lock().unwrap().is_empty());
        let deleted = deleted.lock().unwrap();
        assert_eq!(deleted.len(), count);
        let root = inbox().channel().unwrap();
        assert_eq!(deleted.last().unwrap(), root.as_str());
    }

    #[tokio::test]
    async fn test_inbox_host_final_url_must_be_the_requested_one() {
        let claim = [7; 110];
        let mut receipt = receipt(&claim).await;
        let message = messages(&claim).await.into_values().next().unwrap();
        let root = inbox().channel().unwrap();
        for (url, refused) in [
            (root.to_string(), false),
            (String::new(), true),
            ("https://other.example/inbox/message".to_owned(), true),
            (format!("{root}?"), true),
            (format!("{root}/"), true),
        ] {
            let message = message.clone();
            let host = Fake::new(move |request| {
                Some(RelayResponse {
                    url: url.clone(),
                    ..answer(request, 200, &[&message])
                })
            });
            let error = refused.then_some(Error::Unavailable);
            assert_eq!(inbox().read(&host, WAIT).await.err(), error);
            let deleted = inbox().acknowledge(&host, &mut receipt).await;
            assert_eq!(deleted.err(), error);
        }
    }

    #[tokio::test]
    async fn test_inbox_host_status_depends_on_operation() {
        let mut receipt = receipt(&[7; 110]).await;
        for (status, read, deleted) in [
            (0, Some(refused(0)), Err(refused(0))),
            (302, Some(refused(302)), Err(refused(302))),
            (404, Some(refused(404)), Ok(())),
            (408, None, Err(refused(408))),
            (500, Some(refused(500)), Err(refused(500))),
        ] {
            let host = Fake::new(move |request| Some(answer(request, status, &[])));
            match read {
                Some(error) => {
                    assert_eq!(inbox().read(&host, WAIT).await.err(), Some(error));
                }
                None => assert!(inbox().read(&host, WAIT).await.unwrap().is_none()),
            }
            let done = inbox().acknowledge(&host, &mut receipt).await;
            assert_eq!(done, deleted);
        }
    }

    #[tokio::test]
    async fn test_inbox_host_body_limit() {
        // An empty body shows that the declared length alone is refused.
        let declared = Fake::new(|request| {
            Some(RelayResponse {
                headers: vec![Header::new("Content-Length", &(PART + 1).to_string())],
                ..answer(request, 200, &[])
            })
        });
        let chunked = Fake::new(|request| Some(answer(request, 200, &[&[0; PART], &[0]])));
        for host in [declared, chunked] {
            let read = inbox().read(&host, WAIT).await;
            assert_eq!(read.err(), Some(Error::Oversized { limit: PART }));
        }
    }

    #[tokio::test]
    async fn test_inbox_host_throttle_backoff() {
        let mut receipt = receipt(&[7; 110]).await;
        // The host's clock is two seconds after the epoch.
        for (value, seconds) in [
            (None, 1),
            (Some("7"), 7),
            (Some("Thu, 01 Jan 1970 00:00:12 GMT"), 10),
            (Some("soon"), 1),
        ] {
            let host = Fake::new(move |request| {
                let header = value.map(|value| Header::new("Retry-After", value));
                Some(RelayResponse {
                    headers: header.into_iter().collect(),
                    ..answer(request, 429, &[])
                })
            });
            let backoff = Some(Duration::from_secs(seconds));
            let read = inbox().read(&host, WAIT).await.err().unwrap();
            assert_eq!(read.backoff(), backoff);
            let deleted = inbox().acknowledge(&host, &mut receipt).await;
            assert_eq!(deleted.unwrap_err().backoff(), backoff);
        }
    }

    #[tokio::test]
    async fn test_inbox_host_deadline_drops_the_open_requests() {
        let claim = vec![7; PART * (PARALLEL + 2)];
        let messages = messages(&claim).await;
        let root = inbox().channel().unwrap();
        let reading = Fake::new(move |request| {
            (request.url() == &root)
                .then(|| answer(request, 200, &[&messages[request.url().as_str()]]))
        });
        let wait = Duration::from_micros(1_500);
        assert!(inbox().read(&reading, wait).await.unwrap().is_none());
        assert_eq!(reading.slept_ms.load(Ordering::Relaxed), 2);
        assert_eq!(reading.most_open.load(Ordering::Relaxed), PARALLEL);
        assert_eq!(reading.open.load(Ordering::Relaxed), 0);

        // The first group is deleted. The rest stays open until the deadline.
        let mut receipt = receipt(&claim).await;
        let asked = AtomicUsize::new(0);
        let deleting = Fake::new(move |request| {
            let first = asked.fetch_add(1, Ordering::Relaxed) < PARALLEL;
            first.then(|| answer(request, 200, &[]))
        });
        let done = inbox().acknowledge(&deleting, &mut receipt).await;
        assert_eq!(done, Err(Error::Timeout));
        assert_eq!(receipt.next, PARALLEL);
        assert_eq!(deleting.slept_ms.load(Ordering::Relaxed), 9_000);
        assert_eq!(deleting.most_open.load(Ordering::Relaxed), 3);
        assert_eq!(deleting.open.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_inbox_host_deadline_bounds() {
        let host = Fake::new(|_| panic!("no request without time"));
        let read = inbox().read(&host, Duration::ZERO).await;
        assert!(read.unwrap().is_none());
        for (limit, ms) in [
            (Duration::from_nanos(1), 1),
            (Duration::from_millis(3), 3),
            (Duration::MAX, u64::MAX),
        ] {
            assert_eq!(within(&host, limit, ready(())).await, Some(()));
            assert_eq!(host.slept_ms.load(Ordering::Relaxed), ms);
        }
    }

    #[test]
    fn test_inbox_limits_each_chunk_before_appending() {
        let mut body = Vec::new();
        append(&mut body, b"ab", 3).unwrap();
        assert!(matches!(
            append(&mut body, b"cd", 3),
            Err(Error::Oversized { limit: 3 })
        ));
        assert_eq!(body, b"ab");
        append(&mut body, b"c", 3).unwrap();
        assert_eq!(body, b"abc");
    }

    #[test]
    fn test_inbox_status_depends_on_operation() {
        for method in ["GET", "POST", "DELETE"] {
            check_status(method, 200, &[], 0).unwrap();
            for status in [302, 307] {
                assert!(check_status(method, status, &[], 0).is_err());
            }
            let gone = check_status(method, 404, &[], 0);
            assert_eq!(gone.is_ok(), method == "DELETE");
            let timeout = check_status(method, 408, &[], 0);
            if method == "GET" {
                assert!(matches!(timeout, Err(Error::Timeout)));
            } else {
                assert!(matches!(timeout, Err(Error::Server { status: 408, .. })));
            }
        }
        assert!(check_status("GET", 206, &[], 0).is_err());
        assert!(matches!(
            check_status("POST", 413, &[], 0),
            Err(Error::Server { status: 413, .. })
        ));
    }

    #[test]
    fn test_inbox_preserves_throttle_status_and_delay() {
        for status in [429, 503] {
            for method in ["GET", "POST", "DELETE"] {
                for delay in [None, Some(Duration::from_secs(7))] {
                    let header = delay.map(|_| Header::new("retry-after", "7"));
                    let headers: Vec<_> = header.into_iter().collect();
                    assert!(matches!(
                        check_status(method, status, &headers, 0),
                        Err(Error::Server { status: code, retry_after })
                            if code == status && retry_after == delay
                    ));
                }
            }
        }
    }

    #[test]
    fn test_inbox_retry_after_date_and_ambiguous_values() {
        let delay = |value, now_ms| retry_after(&[Header::new("retry-after", value)], now_ms);
        let date = "Thu, 01 Jan 1970 00:00:12 GMT";
        assert_eq!(delay(date, 0), Some(Duration::from_secs(12)));
        assert_eq!(delay(date, 15_000), Some(Duration::ZERO));
        for value in ["+5", "-1", "", "1, 2", "18446744073709551616"] {
            assert_eq!(delay(value, 0), None);
        }
        let repeated = ["5", "6"].map(|value| Header::new("retry-after", value));
        assert_eq!(retry_after(&repeated, 0), None);
    }
}
