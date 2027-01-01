//! The inbox's HTTP, timer and clock on native targets: reqwest, Tokio and the system clock
//! (Dispatch wire 3.10.1).

use std::time::Duration;

use inbox_http::header::HeaderMap;
use inbox_http::{Client, Method, Request, RequestBuilder, Response};
use url::Url;

use super::relay::{InboxRelay, RelayBody, RelayRequest, RelayResponse, check_status};
use super::{Error, PART};
use crate::clock::{Clock, SystemClock};
use crate::transport::{BoxFuture, Header};

/// Builds relay requests using the host's network settings. A reqwest 0.13
/// client implements this directly. Use [`inbox_http::redirect::Policy::none`]
/// on the sending client. Do not delegate to a builder that follows redirects.
/// Checking the response URL cannot prevent a redirect already followed.
///
/// Production hosts should require HTTPS and restrict the relay to approved
/// destinations before connecting. Keep channel URLs out of logs and errors.
/// The caller sets a deadline for the whole operation.
///
/// Every `InboxHttp` is an [`InboxRelay`], with Tokio's timer and the system clock.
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

impl<T: InboxHttp> InboxRelay for T {
    fn send(&self, request: RelayRequest) -> BoxFuture<'_, Result<RelayResponse, Error>> {
        Box::pin(async move {
            let method =
                Method::from_bytes(request.method().as_bytes()).map_err(|_| Error::Unavailable)?;
            send(self, method, request.url().clone(), None).await
        })
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'_, ()> {
        Box::pin(tokio::time::sleep(Duration::from_millis(ms)))
    }

    fn now_ms(&self) -> u64 {
        SystemClock.now_ms()
    }
}

struct Body(Response);

impl RelayBody for Body {
    fn chunk(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, Error>> {
        Box::pin(async move {
            let chunk = self.0.chunk().await.map_err(transport)?;
            Ok(chunk.map(Vec::from))
        })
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

fn readable(headers: &HeaderMap) -> Vec<Header> {
    headers
        .iter()
        .map(|(name, value)| Header {
            name: name.as_str().to_owned(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect()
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

/// Sends one request and reports `url` as the one that answered, once the answer is known to
/// come from the prepared destination.
async fn send(
    client: &impl InboxHttp,
    method: Method,
    url: Url,
    body: Option<Vec<u8>>,
) -> Result<RelayResponse, Error> {
    let (client, request, destination) = prepare(client, &method, url.clone(), body).await?;
    let response = client.execute(request).await.map_err(transport)?;
    check_destination(&destination, response.url())?;
    Ok(RelayResponse {
        status: response.status().as_u16(),
        url: url.into(),
        headers: readable(response.headers()),
        body: Box::new(Body(response)),
    })
}

fn check_destination(requested: &Url, received: &Url) -> Result<(), Error> {
    if requested != received {
        return Err(Error::Unavailable);
    }
    Ok(())
}

pub(super) async fn post(client: &impl InboxHttp, url: Url, body: Vec<u8>) -> Result<(), Error> {
    if body.len() > PART {
        return Err(Error::Oversized { limit: PART });
    }
    let response = send(client, Method::POST, url, Some(body)).await?;
    check_status("POST", response.status, &response.headers, client.now_ms())
}

#[cfg(test)]
mod tests {
    use super::super::relay::{delete, get};
    use super::*;
    use inbox_http::header::{HeaderValue, RETRY_AFTER};

    #[test]
    fn test_inbox_unreadable_retry_after_is_not_missing() {
        let unreadable = HeaderValue::from_bytes(b"7\xff").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("5"));
        for (add, seconds) in [(None, Some(5)), (Some(unreadable), None)] {
            if let Some(value) = add {
                headers.append(RETRY_AFTER, value);
            }
            assert_eq!(
                check_status("GET", 429, &readable(&headers), 0),
                Err(Error::Server {
                    status: 429,
                    retry_after: seconds.map(Duration::from_secs),
                })
            );
        }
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
