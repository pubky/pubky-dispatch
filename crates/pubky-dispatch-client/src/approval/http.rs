//! Single-message HTTP operations for a retained inbox (Dispatch wire 3.10.1).

use std::time::{Duration, SystemTime};

use inbox_http::header::{HeaderMap, RETRY_AFTER};
use inbox_http::{Client, Method, Request, RequestBuilder, Response, StatusCode};
use url::Url;

use super::{Error, PART};

/// Builds relay requests using the host's network settings. A reqwest 0.13
/// client implements this directly. Use [`inbox_http::redirect::Policy::none`]
/// on the sending client. Do not delegate to a builder that follows redirects.
/// Checking the response URL cannot prevent a redirect already followed.
///
/// Production hosts should require HTTPS and restrict the relay to approved
/// destinations before connecting. Keep channel URLs out of logs and errors.
/// The caller sets a deadline for the whole operation.
pub trait InboxHttp: Sync {
    /// Prepare one request without sending it or setting its body.
    ///
    /// # Errors
    ///
    /// Return [`Error::Timeout`] on timeout, [`Error::InvalidInbox`] for a relay
    /// the client never contacts, which ends its delivery, or
    /// [`Error::Unavailable`] if the client cannot prepare the request now.
    fn request(
        &self,
        method: Method,
        url: Url,
    ) -> impl Future<Output = Result<RequestBuilder, Error>> + Send;
}

impl InboxHttp for Client {
    async fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, Error> {
        Ok(Client::request(self, method, url))
    }
}

// A reqwest error can include the full channel URL.
fn transport(error: inbox_http::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Unavailable
    }
}

fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let value = values.next()?.to_str().ok()?.trim_matches([' ', '\t']);
    if values.next().is_some() {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

fn check_status(method: &Method, status: StatusCode, headers: &HeaderMap) -> Result<(), Error> {
    if method == Method::GET {
        match status {
            StatusCode::OK => return Ok(()),
            StatusCode::REQUEST_TIMEOUT => return Err(Error::Timeout),
            _ => {}
        }
    } else if status.is_success() || (method == Method::DELETE && status == StatusCode::NOT_FOUND) {
        return Ok(());
    }
    Err(Error::Server {
        status: status.as_u16(),
        retry_after: retry_after(headers, SystemTime::now()),
    })
}

async fn prepare(
    client: &impl InboxHttp,
    method: &Method,
    url: Url,
    body: Option<Vec<u8>>,
) -> Result<(Client, Request, Url), Error> {
    let mut builder = client.request(method.clone(), url.clone()).await?;
    if let Some(body) = body {
        builder = builder.body(body);
    }
    let (client, request) = builder.build_split();
    let request = request.map_err(transport)?;
    let destination = prepared_destination(method, &url, &request)?;
    Ok((client, request, destination))
}

fn prepared_destination(method: &Method, url: &Url, request: &Request) -> Result<Url, Error> {
    // Resolution may replace the relay host and port (Dispatch wire 3.10.1).
    let target = request.url();
    if request.method() != method
        || target.scheme() != url.scheme()
        || !target.has_host()
        || !target.username().is_empty()
        || target.password().is_some()
        || target.path() != url.path()
        || target.query().is_some()
        || target.fragment().is_some()
    {
        return Err(Error::Unavailable);
    }
    Ok(target.clone())
}

async fn send(
    client: &impl InboxHttp,
    method: Method,
    url: Url,
    body: Option<Vec<u8>>,
) -> Result<Response, Error> {
    let (client, request, destination) = prepare(client, &method, url, body).await?;
    let response = client.execute(request).await.map_err(transport)?;
    check_destination(&destination, response.url())?;
    check_status(&method, response.status(), response.headers())?;
    Ok(response)
}

fn check_destination(requested: &Url, received: &Url) -> Result<(), Error> {
    if requested != received {
        return Err(Error::Unavailable);
    }
    Ok(())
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
    client: &impl InboxHttp,
    url: Url,
    limit: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let limit = limit.min(PART);
    let read = async {
        let mut response = send(client, Method::GET, url, None).await?;
        if response
            .content_length()
            .is_some_and(|len| len > limit as u64)
        {
            return Err(Error::Oversized { limit });
        }
        let mut body = Vec::with_capacity(limit);
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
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

pub(super) async fn post(client: &impl InboxHttp, url: Url, body: Vec<u8>) -> Result<(), Error> {
    if body.len() > PART {
        return Err(Error::Oversized { limit: PART });
    }
    send(client, Method::POST, url, Some(body)).await?;
    Ok(())
}

pub(super) async fn delete(client: &impl InboxHttp, url: Url) -> Result<(), Error> {
    send(client, Method::DELETE, url, None).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use inbox_http::header::HeaderValue;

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
        let headers = HeaderMap::new();
        for method in [Method::GET, Method::POST, Method::DELETE] {
            check_status(&method, StatusCode::OK, &headers).unwrap();
            for status in [StatusCode::FOUND, StatusCode::TEMPORARY_REDIRECT] {
                assert!(check_status(&method, status, &headers).is_err());
            }
            let gone = check_status(&method, StatusCode::NOT_FOUND, &headers);
            assert_eq!(gone.is_ok(), method == Method::DELETE);
            let timeout = check_status(&method, StatusCode::REQUEST_TIMEOUT, &headers);
            if method == Method::GET {
                assert!(matches!(timeout, Err(Error::Timeout)));
            } else {
                assert!(matches!(timeout, Err(Error::Server { status: 408, .. })));
            }
        }
        assert!(check_status(&Method::GET, StatusCode::PARTIAL_CONTENT, &headers).is_err());
        assert!(matches!(
            check_status(&Method::POST, StatusCode::PAYLOAD_TOO_LARGE, &headers),
            Err(Error::Server { status: 413, .. })
        ));
    }

    #[test]
    fn test_inbox_preserves_throttle_status_and_delay() {
        let mut headers = HeaderMap::new();
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            for method in [Method::GET, Method::POST, Method::DELETE] {
                for delay in [None, Some(Duration::from_secs(7))] {
                    headers.clear();
                    if delay.is_some() {
                        headers.insert(RETRY_AFTER, HeaderValue::from_static("7"));
                    }
                    assert!(matches!(
                        check_status(&method, status, &headers),
                        Err(Error::Server { status: code, retry_after })
                            if code == status.as_u16() && retry_after == delay
                    ));
                }
            }
        }
    }

    #[test]
    fn test_inbox_retry_after_date_and_ambiguous_values() {
        let mut headers = HeaderMap::new();
        let now = SystemTime::UNIX_EPOCH;
        headers.insert(
            RETRY_AFTER,
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:12 GMT"),
        );
        assert_eq!(retry_after(&headers, now), Some(Duration::from_secs(12)));
        assert_eq!(
            retry_after(&headers, now + Duration::from_secs(15)),
            Some(Duration::ZERO)
        );
        for value in ["+5", "-1", "", "1, 2", "18446744073709551616"] {
            headers.insert(RETRY_AFTER, HeaderValue::from_static(value));
            assert_eq!(retry_after(&headers, now), None);
        }
        headers.insert(RETRY_AFTER, HeaderValue::from_static("5"));
        headers.append(RETRY_AFTER, HeaderValue::from_static("6"));
        assert_eq!(retry_after(&headers, now), None);
    }

    #[tokio::test]
    async fn test_inbox_uses_the_destination_chosen_by_the_request_builder() {
        struct Resolving(Client);
        impl InboxHttp for Resolving {
            async fn request(&self, method: Method, mut url: Url) -> Result<RequestBuilder, Error> {
                url.set_host(Some("resolved.example")).unwrap();
                url.set_port(Some(8443)).unwrap();
                Ok(self.0.request(method, url))
            }
        }
        // A workspace build gives this client TLS, which needs a provider even for plain HTTP.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Resolving(
            Client::builder()
                .redirect(inbox_http::redirect::Policy::none())
                .build()
                .unwrap(),
        );
        let original = Url::parse("https://relay.example/inbox/message").unwrap();
        let resolved = Url::parse("https://resolved.example:8443/inbox/message").unwrap();
        for method in [Method::GET, Method::POST, Method::DELETE] {
            let body = (method == Method::POST).then(|| vec![1, 2, 3]);
            let (_, request, destination) = prepare(&client, &method, original.clone(), body)
                .await
                .unwrap();
            assert_eq!(request.method(), method);
            assert_eq!(request.url(), &resolved);
            assert_eq!(check_destination(&destination, &resolved), Ok(()));
            assert_eq!(
                check_destination(&destination, &original),
                Err(Error::Unavailable)
            );
        }
    }

    #[test]
    fn test_inbox_resolution_preserves_the_operation() {
        let url = Url::parse("https://relay.example/inbox/message").unwrap();
        for (method, target) in [
            (Method::POST, url.as_str()),
            (Method::GET, "http://relay.example/inbox/message"),
            (Method::GET, "https://relay.example/inbox/other"),
            (Method::GET, "https://relay.example/inbox/message?extra"),
            (Method::GET, "https://relay.example/inbox/message#extra"),
            (Method::GET, "https://user@relay.example/inbox/message"),
        ] {
            let request = Request::new(method, Url::parse(target).unwrap());
            assert_eq!(
                prepared_destination(&Method::GET, &url, &request),
                Err(Error::Unavailable)
            );
        }
    }

    #[tokio::test]
    async fn test_inbox_only_read_timeouts_are_pending() {
        struct TimedOut;
        impl InboxHttp for TimedOut {
            async fn request(&self, _: Method, _: Url) -> Result<RequestBuilder, Error> {
                Err(Error::Timeout)
            }
        }

        let url = Url::parse("https://relay.example/inbox/message").unwrap();
        check_destination(&url, &url).unwrap();
        assert_eq!(
            check_destination(&url, &url.join("elsewhere").unwrap()),
            Err(Error::Unavailable)
        );
        assert!(get(&TimedOut, url.clone(), 1).await.unwrap().is_none());
        assert!(matches!(
            post(&TimedOut, url.clone(), vec![0; PART + 1]).await,
            Err(Error::Oversized { limit: PART })
        ));
        assert!(matches!(
            post(&TimedOut, url.clone(), vec![0; PART]).await,
            Err(Error::Timeout)
        ));
        assert!(matches!(delete(&TimedOut, url).await, Err(Error::Timeout)));
    }
}
