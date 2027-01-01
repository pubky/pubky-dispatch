//! The HTTP API's transport (Dispatch wire 7).
//!
//! This module carries requests between the network and the service: it routes each
//! request (Dispatch wire 7.4), refuses a body over its call's cap before reading it
//! (Dispatch wire 7.1), finds the request's network source (Dispatch wire 7.2), and hands the
//! request to a [`Handler`], which runs the processing order of Dispatch wire 7.3 and signs
//! every answer. The method, path and query reach the handler exactly as sent, since the
//! request signature covers them. A browser's preflight never reaches the handler: the
//! transport answers it itself, unsigned, and lets web pages read every other answer
//! (Dispatch wire 7.1).

mod cors;
pub mod error;
pub mod route;
pub mod source;

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use futures_util::StreamExt;

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use self::{
    route::Route,
    source::{NetworkSource, ProxyConfig},
};

/// The API listener's settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// The Dispatch origin, exactly as `identity.json` names it in `inbox.url`, such as
    /// `https://dispatch.example`. Requests sign it (Dispatch wire 7.1). Required to serve.
    pub origin: Option<String>,
    /// Address to listen on. TLS is terminated in front of the service.
    pub listen: SocketAddr,
    /// Allow an `http://` origin, for development only.
    pub allow_insecure_origin: bool,
    /// Reverse proxies whose report of the client's address the service believes.
    pub proxy: ProxyConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            origin: None,
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            allow_insecure_origin: false,
            proxy: ProxyConfig::default(),
        }
    }
}

/// A server setting that breaks a rule.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("server.{name}: {reason}")]
pub struct ServerConfigError {
    /// The setting's name.
    pub name: &'static str,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl ServerConfig {
    /// Check the settings.
    pub fn validate(&self) -> Result<(), ServerConfigError> {
        if let Some(origin) = &self.origin {
            check_origin(origin, self.allow_insecure_origin).map_err(|reason| {
                ServerConfigError {
                    name: "origin",
                    reason,
                }
            })?;
        }
        if self.proxy.header.is_empty() || HeaderName::try_from(&self.proxy.header).is_err() {
            return Err(ServerConfigError {
                name: "proxy.header",
                reason: "not a header name",
            });
        }
        Ok(())
    }
}

/// Check the service's lower-case origin. An HTTPS origin must be a valid
/// `inbox.url` (Dispatch wire 3.3). Requests sign it byte for byte (Dispatch wire 7.1).
pub fn check_origin(origin: &str, allow_insecure: bool) -> Result<(), &'static str> {
    let authority = match origin.strip_prefix("https://") {
        Some(rest) => rest,
        None if allow_insecure => origin
            .strip_prefix("http://")
            .ok_or("must start with https:// or http://")?,
        None => return Err("must start with https://"),
    };
    if authority.is_empty() {
        return Err("has no host");
    }
    if authority
        .chars()
        .any(|c| matches!(c, '/' | '?' | '#' | '@') || c.is_whitespace() || c.is_control())
    {
        return Err("must be scheme and host only, without a path, query, fragment or user");
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            port.parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or("has an invalid port")?;
            host
        }
        _ => authority,
    };
    if host.is_empty() {
        return Err("has no host");
    }
    if host.chars().any(|c| c.is_ascii_uppercase()) {
        return Err("must be lower case");
    }
    if origin.starts_with("https://") && !pubky_dispatch_core::records::is_origin(origin) {
        return Err("must be a valid inbox.url in identity.json");
    }
    Ok(())
}

/// A routed request, for the [`Handler`].
#[derive(Debug)]
pub struct DispatchRequest {
    /// The route.
    pub route: Route,
    /// The method, exactly as sent; a routed one is in upper case, as the routes name it.
    pub method: String,
    /// The path and query exactly as sent.
    pub path_and_query: String,
    /// The headers, as received.
    pub headers: HeaderMap,
    /// The body, read whole, within its call's cap.
    pub body: Bytes,
    /// The network source; `None` when the service can't tell it.
    pub source: Option<NetworkSource>,
}

impl DispatchRequest {
    /// The signed request headers as received ([`SignedHeaders::of`]).
    pub fn signed_headers(&self) -> SignedHeaders {
        SignedHeaders::of(&self.headers)
    }
}

/// The signed request headers of a request (Dispatch wire 7.1), its eight `Dispatch-*` request
/// headers, each value exactly as received, its bytes, in the order received. The service
/// reads them only through this type, never from the HTTP header map, so no conversion
/// drops a value it can't read: a value repeated, empty or not printable ASCII is seen, and
/// refused at routing ([`SignedHeaders::broken_rule`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedHeaders(pubky_dispatch_core::http::ReceivedHeaders);

impl SignedHeaders {
    /// The one conversion of an HTTP header map into the signed request headers: every value
    /// of each of the eight, as its bytes, so it represents each exactly.
    pub fn of(map: &HeaderMap) -> Self {
        SignedHeaders(pubky_dispatch_core::http::ReceivedHeaders::of(
            map.iter()
                .map(|(name, value)| (name.as_str(), value.as_bytes())),
        ))
    }

    /// The headers as a received request covers them (Dispatch wire 7.1).
    pub fn received(&self) -> &pubky_dispatch_core::http::ReceivedHeaders {
        &self.0
    }

    /// The header rule they break, as the reason of its `400 bad_request` (Dispatch wire 7.1
    /// "Each header once, as text").
    pub fn broken_rule(&self) -> Option<&'static str> {
        self.0.broken_rule()
    }

    /// The text of the header `name`: `None` when it is absent, and also when it is
    /// repeated, empty or not printable ASCII, which a request is refused for at routing
    /// before anything reads it.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.0.values(name) {
            [value] if self.0.broken_rule().is_none() => std::str::from_utf8(value).ok(),
            _ => None,
        }
    }
}

/// An answer from the [`Handler`].
#[derive(Debug, Default)]
pub struct DispatchResponse {
    /// The HTTP status.
    pub status: u16,
    /// Headers, such as `Dispatch-Service-Signature`, `Dispatch-Server-Time` and `Dispatch-Head`.
    /// `Content-Type: application/json` is added when absent, and the transport sets the
    /// headers that let web pages read the answer (Dispatch wire 7.1).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// The body.
    pub body: Vec<u8>,
}

/// A request the transport refuses before the handler runs it. The handler still answers
/// it, so that the answer is signed like every other, over the request as received (Dispatch
/// wire 7.1).
#[derive(Debug)]
pub enum Refusal {
    /// No such route: `404`, signed with the service key (Dispatch wire 7.3 step 1).
    UnknownRoute {
        /// The method, exactly as sent.
        method: String,
        /// The path and query exactly as sent.
        path_and_query: String,
        /// The request's headers.
        headers: HeaderMap,
        /// The body, read whole within the cap of a request without a route.
        body: Bytes,
    },
    /// A body over its call's cap: `413 too_large`, before the body is read (Dispatch wire 7.1).
    TooLarge {
        /// The route, if the request had one.
        route: Option<Route>,
        /// The method, exactly as sent.
        method: String,
        /// The path and query exactly as sent.
        path_and_query: String,
        /// The request's headers. The body isn't read, so the answer binds none (Dispatch wire
        /// 7.1).
        headers: HeaderMap,
        /// The cap.
        cap: u64,
    },
}

/// A future returned by a [`Handler`].
pub type HandlerFuture<'a> = Pin<Box<dyn Future<Output = DispatchResponse> + Send + 'a>>;

/// The service behind the transport: it runs a request's processing order and signs every
/// answer. It never sees a browser's preflight, which the transport answers unsigned (Dispatch
/// wire 7.1).
pub trait Handler: Send + Sync + 'static {
    /// Answer a routed request.
    fn handle(&self, request: DispatchRequest) -> HandlerFuture<'_>;

    /// Answer a request the transport refused.
    fn refuse(&self, refusal: Refusal) -> HandlerFuture<'_>;
}

#[derive(Clone)]
struct Shared {
    handler: Arc<dyn Handler>,
    proxy: Arc<ProxyConfig>,
}

/// The API's routes, all through `handler`. Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()`, since each request needs its peer
/// address.
pub fn router(handler: Arc<dyn Handler>, proxy: ProxyConfig) -> Router {
    Router::new().fallback(dispatch).with_state(Shared {
        handler,
        proxy: Arc::new(proxy),
    })
}

/// Maximum idle time allowed between HTTP request body chunks before aborting the read.
const BODY_CHUNK_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum total time allowed to read an HTTP request body (matches the 5-minute
/// `Dispatch-Timestamp` window).
const BODY_TOTAL_TIMEOUT: Duration = Duration::from_secs(300);

enum BodyReadError {
    TooLarge,
    Timeout,
    Stream,
}

async fn read_body_bounded(
    body: Body,
    limit: usize,
    chunk_timeout: Duration,
    total_timeout: Duration,
) -> Result<Bytes, BodyReadError> {
    let mut stream = body.into_data_stream();
    let read = async {
        let mut first: Option<Bytes> = None;
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let next = tokio::time::timeout(chunk_timeout, stream.next())
                .await
                .map_err(|_| BodyReadError::Timeout)?;
            let Some(chunk) = next else {
                break;
            };
            let chunk = chunk.map_err(|_| BodyReadError::Stream)?;
            if chunk.is_empty() {
                continue;
            }
            let current = first.as_ref().map_or(buf.len(), Bytes::len);
            if current.saturating_add(chunk.len()) > limit {
                return Err(BodyReadError::TooLarge);
            }
            if buf.is_empty() && first.is_none() {
                first = Some(chunk);
            } else {
                if let Some(prev) = first.take() {
                    buf.extend_from_slice(&prev);
                }
                buf.extend_from_slice(&chunk);
            }
        }
        Ok(first.unwrap_or_else(|| Bytes::from(buf)))
    };
    tokio::time::timeout(total_timeout, read)
        .await
        .map_err(|_| BodyReadError::Timeout)?
}

/// Answer a request. A preflight is answered before routing, the body and the handler
/// (Dispatch wire 7.3); web pages may read every other answer (Dispatch wire 7.1).
async fn dispatch(
    State(shared): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Response {
    let started = Instant::now();
    if cors::is_preflight(&request) {
        let response = cors::preflight_answer();
        record_http_metrics("preflight", response.status(), started, "preflight");
        return response;
    }
    let mut response = route_and_answer(shared, peer, request, started).await;
    cors::expose(&mut response);
    response
}

/// Route a request, read its body and answer it through the handler.
async fn route_and_answer(
    shared: Shared,
    peer: SocketAddr,
    request: axum::extract::Request,
    started: Instant,
) -> Response {
    let (parts, body) = request.into_parts();
    let method = parts.method.as_str().to_string();
    let path_and_query = parts.uri.path_and_query().map_or_else(
        || parts.uri.path().to_string(),
        |pq| pq.as_str().to_string(),
    );
    let routed = route::route(&method, &path_and_query);
    let call = routed.as_ref().map_or("unknown", |route| route.call.name());
    let cap = route::body_cap(&method, &path_and_query, routed.as_ref());

    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let answer = if declared.is_some_and(|length| length > cap) {
        shared
            .handler
            .refuse(Refusal::TooLarge {
                route: routed,
                method,
                path_and_query,
                headers: parts.headers,
                cap,
            })
            .await
    } else {
        let limit = usize::try_from(cap).unwrap_or(usize::MAX);
        match read_body_bounded(body, limit, BODY_CHUNK_TIMEOUT, BODY_TOTAL_TIMEOUT).await {
            Err(BodyReadError::TooLarge) => {
                shared
                    .handler
                    .refuse(Refusal::TooLarge {
                        route: routed,
                        method,
                        path_and_query,
                        headers: parts.headers,
                        cap,
                    })
                    .await
            }
            Err(BodyReadError::Timeout) => {
                let status = StatusCode::REQUEST_TIMEOUT;
                record_http_metrics(call, status, started, "request body timed out");
                return aborted_body_response(
                    status,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "request body read timed out",
                    ),
                );
            }
            Err(BodyReadError::Stream) => {
                let status = StatusCode::BAD_REQUEST;
                record_http_metrics(call, status, started, "request body stream failed");
                return aborted_body_response(
                    status,
                    std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "request body stream failed",
                    ),
                );
            }
            Ok(body) => match routed {
                None => {
                    shared
                        .handler
                        .refuse(Refusal::UnknownRoute {
                            method,
                            path_and_query,
                            headers: parts.headers,
                            body,
                        })
                        .await
                }
                Some(route) => {
                    let client = shared.proxy.client_ip(peer.ip(), &parts.headers);
                    shared
                        .handler
                        .handle(DispatchRequest {
                            route,
                            method,
                            path_and_query,
                            headers: parts.headers,
                            body,
                            source: Some(NetworkSource::of(client)),
                        })
                        .await
                }
            },
        }
    };

    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    record_http_metrics(call, status, started, "request");
    to_response(status, answer)
}

fn record_http_metrics(call: &'static str, status: StatusCode, started: Instant, message: &str) {
    metrics::counter!(
        "pubky_dispatch_http_requests_total",
        "call" => call,
        "status" => status.as_str().to_string()
    )
    .increment(1);
    metrics::histogram!("pubky_dispatch_http_request_seconds", "call" => call)
        .record(started.elapsed().as_secs_f64());
    tracing::debug!(call, status = status.as_u16(), "{message}");
}

/// End an incomplete or timed-out request body read as a transport failure rather than
/// sending a complete unsigned HTTP error response that Dispatch clients would reject as a
/// service signature mismatch (Dispatch wire 7.1).
fn aborted_body_response(status: StatusCode, error: std::io::Error) -> Response {
    let stream = futures_util::stream::once(async move { Err::<Bytes, std::io::Error>(error) });
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

fn to_response(status: StatusCode, answer: DispatchResponse) -> Response {
    let mut response = (status, Body::from(answer.body)).into_response();
    let headers = response.headers_mut();
    for (name, value) in answer.headers {
        headers.append(name, value);
    }
    headers
        .entry(header::CONTENT_TYPE)
        .or_insert(HeaderValue::from_static("application/json"));
    response
}

/// Serve `router` on `listener` until `shutdown` resolves, with each connection's peer
/// address.
pub async fn serve(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    // Small JSON answers: no Nagle delay.
    let listener = axum::serve::ListenerExt::tap_io(listener, |tcp| {
        if let Err(error) = tcp.set_nodelay(true) {
            tracing::debug!(%error, "TCP_NODELAY");
        }
    });
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{error::ApiError, route::Call};
    use axum::{body::to_bytes, extract::connect_info::MockConnectInfo, http::Request};
    use parking_lot::Mutex;
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };
    use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};
    use tower::ServiceExt;

    /// A handled request: its call, path and query, body length and source.
    type Handled = (Call, String, usize, Option<NetworkSource>);

    #[derive(Default)]
    struct Recorder {
        handled: Mutex<Vec<Handled>>,
        refused: Mutex<Vec<String>>,
    }

    impl Handler for Recorder {
        fn handle(&self, request: DispatchRequest) -> HandlerFuture<'_> {
            self.handled.lock().push((
                request.route.call.clone(),
                request.path_and_query.clone(),
                request.body.len(),
                request.source,
            ));
            Box::pin(async move {
                DispatchResponse {
                    status: 200,
                    headers: vec![(
                        HeaderName::from_static("dispatch-server-time"),
                        HeaderValue::from_static("2026-01-01T00:00:00.000Z"),
                    )],
                    body: b"{}".to_vec(),
                }
            })
        }

        fn refuse(&self, refusal: Refusal) -> HandlerFuture<'_> {
            let error = match &refusal {
                Refusal::UnknownRoute { .. } => ApiError::not_found("7.3: no such route"),
                Refusal::TooLarge { cap, .. } => ApiError::body_too_large(*cap),
            };
            self.refused.lock().push(error.code.as_str().to_string());
            Box::pin(async move {
                DispatchResponse {
                    status: error.status(),
                    headers: Vec::new(),
                    body: error.body(),
                }
            })
        }
    }

    /// A handler that gives every request the same answer.
    struct Fixed {
        status: u16,
        headers: Vec<(HeaderName, HeaderValue)>,
    }

    impl Fixed {
        fn answer(&self) -> HandlerFuture<'_> {
            Box::pin(async {
                DispatchResponse {
                    status: self.status,
                    headers: self.headers.clone(),
                    body: b"{}".to_vec(),
                }
            })
        }
    }

    impl Handler for Fixed {
        fn handle(&self, _: DispatchRequest) -> HandlerFuture<'_> {
            self.answer()
        }

        fn refuse(&self, _: Refusal) -> HandlerFuture<'_> {
            self.answer()
        }
    }

    fn app(handler: Arc<dyn Handler>, proxy: ProxyConfig, peer: [u8; 4]) -> Router {
        router(handler, proxy).layer(MockConnectInfo(SocketAddr::from((peer, 4000))))
    }

    async fn send(router: Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = router.oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        (status, headers, body.to_vec())
    }

    #[tokio::test]
    async fn test_http_hands_the_request_to_the_handler() {
        let recorder = Arc::new(Recorder::default());
        let request = Request::post("/v1/abc/ops?x=%41")
            .body(Body::from(vec![b'{'; 100]))
            .expect("request");
        let (status, headers, body) = send(
            app(recorder.clone(), ProxyConfig::default(), [203, 0, 113, 9]),
            request,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"{}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(headers["dispatch-server-time"], "2026-01-01T00:00:00.000Z");
        let handled = recorder.handled.lock();
        assert_eq!(handled.len(), 1);
        let (call, path, length, source) = &handled[0];
        assert_eq!(*call, Call::Ops);
        // The path and query reach the handler exactly as sent.
        assert_eq!(path, "/v1/abc/ops?x=%41");
        assert_eq!(*length, 100);
        assert_eq!(
            *source,
            Some(NetworkSource::V4(Ipv4Addr::new(203, 0, 113, 9)))
        );
    }

    #[tokio::test]
    async fn test_http_unknown_route_is_refused() {
        let recorder = Arc::new(Recorder::default());
        let request = Request::get("/v1/abc/nowhere")
            .body(Body::empty())
            .expect("request");
        let (status, _, body) = send(
            app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
            request,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["code"], "not_found");
        assert!(recorder.handled.lock().is_empty());
    }

    #[tokio::test]
    async fn test_http_declared_length_over_cap_is_refused_unread() {
        let recorder = Arc::new(Recorder::default());
        let request = Request::post("/v1/abc/inbox")
            .header(header::CONTENT_LENGTH, "65537")
            .body(Body::from(vec![0u8; 65_537]))
            .expect("request");
        let (status, _, body) = send(
            app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
            request,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let body: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(body["code"], "too_large");
        assert!(recorder.handled.lock().is_empty());
    }

    #[tokio::test]
    async fn test_http_streamed_body_over_cap_is_refused() {
        let recorder = Arc::new(Recorder::default());
        let chunks = vec![
            Ok::<_, std::io::Error>(Bytes::from(vec![0u8; 40_000])),
            Ok(Bytes::from(vec![0u8; 40_000])),
        ];
        let request = Request::post("/v1/abc/inbox")
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .expect("request");
        let (status, _, _) = send(
            app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
            request,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(recorder.handled.lock().is_empty());
    }

    #[tokio::test]
    async fn test_http_body_at_cap_is_taken() {
        let recorder = Arc::new(Recorder::default());
        let request = Request::post("/v1/abc/inbox")
            .body(Body::from(vec![0u8; 65_536]))
            .expect("request");
        let (status, _, _) = send(
            app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
            request,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(recorder.handled.lock()[0].2, 65_536);
    }

    #[tokio::test]
    async fn test_http_graceful_shutdown_waits_for_withheld_body() {
        let recorder = Arc::new(Recorder::default());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let request_started = Arc::new(tokio::sync::Notify::new());
        let started = request_started.clone();
        let router =
            router(recorder.clone(), ProxyConfig::default()).layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let started = started.clone();
                    async move {
                        started.notify_one();
                        next.run(request).await
                    }
                },
            ));
        let mut server = tokio::spawn(serve(listener, router, async move {
            let _ = shutdown_rx.await;
        }));

        let mut client = timeout(
            Duration::from_secs(1),
            tokio::net::TcpStream::connect(address),
        )
        .await
        .expect("connect deadline")
        .expect("connect");
        client
            .write_all(
                b"POST /v1/enroll HTTP/1.1\r\nHost: dispatch\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("headers");
        timeout(Duration::from_secs(1), request_started.notified())
            .await
            .expect("request start");
        shutdown_tx.send(()).expect("shutdown");

        assert!(
            timeout(Duration::from_millis(100), &mut server)
                .await
                .is_err(),
            "graceful shutdown finished with a request body still pending"
        );
        assert!(recorder.handled.lock().is_empty());

        drop(client);
        timeout(Duration::from_secs(1), server)
            .await
            .expect("server cleanup deadline")
            .expect("server task")
            .expect("server");
    }

    #[tokio::test]
    async fn test_http_get_with_a_body_is_refused() {
        let recorder = Arc::new(Recorder::default());
        let request = Request::get("/v1/abc/feed")
            .body(Body::from("x"))
            .expect("request");
        let (status, _, _) = send(
            app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
            request,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_http_source_from_trusted_proxy() {
        let recorder = Arc::new(Recorder::default());
        let proxy = ProxyConfig {
            trusted: vec!["10.0.0.0/8".parse().expect("net")],
            ..ProxyConfig::default()
        };
        let request = Request::get("/v1/abc/feed")
            .header("x-forwarded-for", "192.0.2.1, 198.51.100.7")
            .body(Body::empty())
            .expect("request");
        send(app(recorder.clone(), proxy, [10, 0, 0, 2]), request).await;
        let source = recorder.handled.lock()[0].3;
        assert_eq!(
            source,
            Some(NetworkSource::of(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 7
            ))))
        );
    }

    #[test]
    fn test_server_origin_rules() {
        for good in [
            "https://dispatch.example",
            "https://dispatch.example:8443",
            "https://dispatch-1.example:65535",
            "https://dispatch.example:443",
        ] {
            assert_eq!(check_origin(good, false), Ok(()), "{good}");
        }
        assert_eq!(check_origin("http://127.0.0.1:8080", true), Ok(()));
        for bad in [
            "http://dispatch.example",
            "dispatch.example",
            "https://",
            "https://dispatch.example/",
            "https://dispatch.example/v1",
            "https://dispatch.example?x",
            "https://dispatch.example#x",
            "https://user@dispatch.example",
            "https://dispatch.example:0",
            "https://dispatch.example:99999",
            "https://dispatch.example:0443",
            "https://dispatch.example:+443",
            "https://dispatch..example",
            "https://-dispatch.example",
            "https://[2001:db8::1]",
            "https://[2001:db8::1]:8443",
            "https://Dispatch.example",
            "https://:443",
        ] {
            assert!(check_origin(bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_server_origin_with_ipv6_listener() {
        let mut config = ServerConfig {
            listen: "[::1]:8080".parse().expect("IPv6 listener"),
            origin: Some("https://dispatch.example".into()),
            ..ServerConfig::default()
        };
        assert_eq!(config.validate(), Ok(()));
        config.origin = Some("https://[::1]".into());
        assert_eq!(config.validate().expect_err("IPv6 literal").name, "origin");
        config.allow_insecure_origin = true;
        assert!(config.validate().is_err());
        config.origin = Some("http://[::1]:8080".into());
        assert_eq!(config.validate(), Ok(()));
    }

    #[test]
    fn test_server_config_validation() {
        assert_eq!(ServerConfig::default().validate(), Ok(()));
        let config = ServerConfig {
            origin: Some("http://localhost:8080".into()),
            ..ServerConfig::default()
        };
        assert_eq!(config.validate().expect_err("insecure").name, "origin");
        let config = ServerConfig {
            allow_insecure_origin: true,
            ..config
        };
        assert_eq!(config.validate(), Ok(()));
        let config = ServerConfig {
            proxy: ProxyConfig {
                header: "bad header".into(),
                ..ProxyConfig::default()
            },
            ..ServerConfig::default()
        };
        assert_eq!(config.validate().expect_err("header").name, "proxy.header");
    }

    #[tokio::test]
    async fn test_http_stream_error_aborts_response_as_transport_failure() {
        let recorder = Arc::new(Recorder::default());
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from_static(b"part")),
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection reset",
            )),
        ];
        let request = Request::post("/v1/abc/inbox")
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .expect("request");
        let response = app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1])
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(
            response.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
        assert!(
            to_bytes(response.into_body(), usize::MAX).await.is_err(),
            "incomplete request body must abort as a transport error rather than an unsigned response"
        );
        assert!(recorder.handled.lock().is_empty());
        assert!(recorder.refused.lock().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_body_bounded_enforces_chunk_and_total_timeouts_and_reassembles() {
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::new()),
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ];
        let got = read_body_bounded(
            Body::from_stream(futures_util::stream::iter(chunks)),
            16,
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .await;
        assert!(matches!(got, Ok(ref bytes) if bytes.as_ref() == b"hello world"));

        let started = tokio::time::Instant::now();
        let stalled = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let timed_out = read_body_bounded(
            Body::from_stream(stalled),
            16,
            Duration::from_secs(30),
            Duration::from_secs(300),
        )
        .await;
        assert!(matches!(timed_out, Err(BodyReadError::Timeout)));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(30),
            "idle chunk deadline must fire before total deadline"
        );

        let started = tokio::time::Instant::now();
        let slow = futures_util::stream::unfold(0u8, |n| async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Some((Ok::<_, std::io::Error>(Bytes::from_static(b"a")), n + 1))
        });
        let total_timed_out = read_body_bounded(
            Body::from_stream(slow),
            1024,
            Duration::from_secs(30),
            Duration::from_secs(25),
        )
        .await;
        assert!(matches!(total_timed_out, Err(BodyReadError::Timeout)));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(25),
            "total body deadline must fire across trickling chunks"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_http_router_body_timeout_aborts_as_transport_failure() {
        let recorder = Arc::new(Recorder::default());
        let stalled = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let request = Request::post("/v1/abc/inbox")
            .body(Body::from_stream(stalled))
            .expect("request");
        let started = tokio::time::Instant::now();
        let response = app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1])
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(started.elapsed(), BODY_CHUNK_TIMEOUT);
        assert_eq!(
            response.headers().get(header::CONNECTION),
            Some(&HeaderValue::from_static("close"))
        );
        assert!(
            to_bytes(response.into_body(), usize::MAX).await.is_err(),
            "timed-out request body must abort as a transport error rather than an unsigned response"
        );
        assert!(recorder.handled.lock().is_empty());
        assert!(recorder.refused.lock().is_empty());
    }

    #[tokio::test]
    async fn test_http_serve_aborted_body_fails_reqwest_body_read_as_transport_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let router = Router::new().fallback(|| async {
            aborted_body_response(
                StatusCode::REQUEST_TIMEOUT,
                std::io::Error::new(std::io::ErrorKind::TimedOut, "request body read timed out"),
            )
        });
        let server = tokio::spawn(async move {
            let _ = serve(listener, router, async {
                let _ = stop_rx.await;
            })
            .await;
        });
        let client = reqwest::Client::new();
        let outcome = match timeout(
            Duration::from_secs(5),
            client.post(format!("http://{addr}/v1/abc/inbox")).send(),
        )
        .await
        .expect("send within bound")
        {
            Ok(response) => timeout(Duration::from_secs(5), response.bytes())
                .await
                .expect("body error within bound"),
            Err(err) => Err(err),
        };
        let err = outcome.expect_err(
            "aborted body read must fail client request/body read as a transport error",
        );
        assert!(
            err.is_request() || err.is_body() || err.is_decode(),
            "expected transport or body read error, got {err:?}"
        );
        let _ = stop_tx.send(());
        let _ = timeout(Duration::from_secs(5), server).await;
    }

    /// The value of `Access-Control-Expose-Headers`.
    const EXPOSED: &str =
        "dispatch-service-signature, dispatch-server-time, dispatch-head, retry-after";

    /// A browser's preflight of a `POST` to `path`.
    fn preflight(path: &str) -> axum::http::request::Builder {
        Request::options(path)
            .header(header::ORIGIN, "https://page.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
    }

    /// `headers`' CORS headers, as names and values, in the order of their names.
    fn cors_headers(headers: &HeaderMap) -> Vec<(&str, &str)> {
        let mut found: Vec<_> = headers
            .iter()
            .filter(|(name, _)| name.as_str().starts_with("access-control-"))
            .map(|(name, value)| (name.as_str(), value.to_str().expect("text")))
            .collect();
        found.sort_unstable();
        found
    }

    /// Exactly the two CORS headers of an answer that isn't a preflight's, one value each.
    fn assert_exposed(headers: &HeaderMap, name: &str) {
        assert_eq!(
            cors_headers(headers),
            [
                ("access-control-allow-origin", "*"),
                ("access-control-expose-headers", EXPOSED),
            ],
            "{name}"
        );
    }

    #[tokio::test]
    async fn test_http_preflight_is_answered_without_the_handler() {
        let metrics = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let _metrics = metrics::set_default_local_recorder(&metrics);
        let recorder = Arc::new(Recorder::default());
        let paths = route::CALLS
            .iter()
            .map(|(_, template)| template.replace(['{', '}'], ""))
            .chain(["/v1/abc/nowhere".to_string()]);
        for path in paths {
            let (status, headers, body) = send(
                app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
                preflight(&path).body(Body::empty()).expect("request"),
            )
            .await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{path}");
            assert!(body.is_empty(), "{path}");
            assert_eq!(
                cors_headers(&headers),
                [
                    (
                        "access-control-allow-headers",
                        "dispatch-identity, dispatch-app, dispatch-cert, dispatch-invite-code, \
                         dispatch-transfer, dispatch-timestamp, dispatch-signature, \
                         dispatch-created, content-type"
                    ),
                    ("access-control-allow-methods", "GET, POST, PUT, DELETE"),
                    ("access-control-allow-origin", "*"),
                    ("access-control-max-age", "7200"),
                ],
                "{path}"
            );
            // No other header, of the Dispatch's or not; the router itself adds the length.
            assert_eq!(headers.len(), 5, "{path}: {headers:?}");
            assert_eq!(headers[header::CONTENT_LENGTH], "0", "{path}");
        }
        assert!(recorder.handled.lock().is_empty());
        assert!(recorder.refused.lock().is_empty());
        let text = metrics.handle().render();
        let counted = format!(
            "pubky_dispatch_http_requests_total{{call=\"preflight\",status=\"204\"}} {}",
            route::CALLS.len() + 1
        );
        assert!(text.contains(&counted), "{text}");
    }

    #[test]
    fn test_http_preflight_allows_every_signed_header_and_method() {
        // Written out, never `*`, which older browsers don't read there.
        let response = cors::preflight_answer();
        let list = |name: HeaderName| -> Vec<&str> {
            let value = response.headers()[name].to_str().expect("text");
            value.split(", ").collect()
        };
        let allowed = list(header::ACCESS_CONTROL_ALLOW_HEADERS);
        for name in pubky_dispatch_core::http::RECEIVED_HEADERS {
            assert!(allowed.contains(&name), "{name}");
        }
        assert!(allowed.contains(&"content-type"));
        assert!(!allowed.contains(&"*"));
        let methods = list(header::ACCESS_CONTROL_ALLOW_METHODS);
        for (method, path) in route::CALLS {
            assert!(methods.contains(method), "{method} {path}");
        }
        assert!(!methods.contains(&"*"));
    }

    #[tokio::test]
    async fn test_http_other_options_requests_are_unknown_routes() {
        let origin = (header::ORIGIN, "https://page.example");
        let asks = (header::ACCESS_CONTROL_REQUEST_METHOD, "POST");
        for (method, sent) in [
            ("OPTIONS", vec![]),
            ("OPTIONS", vec![origin.clone()]),
            ("OPTIONS", vec![asks.clone()]),
            ("options", vec![origin, asks]),
        ] {
            let recorder = Arc::new(Recorder::default());
            let mut request = Request::builder().method(method).uri("/v1/abc/ops");
            for (name, value) in &sent {
                request = request.header(name, *value);
            }
            let (status, headers, _) = send(
                app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
                request.body(Body::empty()).expect("request"),
            )
            .await;
            let name = format!("{method} {sent:?}");
            assert_eq!(status, StatusCode::NOT_FOUND, "{name}");
            assert_exposed(&headers, &name);
            assert_eq!(*recorder.refused.lock(), ["not_found"], "{name}");
            assert!(recorder.handled.lock().is_empty(), "{name}");
        }
    }

    #[tokio::test]
    async fn test_http_preflight_reads_no_body() {
        // Neither a body that never arrives nor a declared length over every cap matters.
        let stalled = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let request = preflight("/v1/abc/ops")
            .header(header::CONTENT_LENGTH, u64::MAX)
            .body(Body::from_stream(stalled))
            .expect("request");
        let recorder = Arc::new(Recorder::default());
        let (status, _, _) = timeout(
            Duration::from_secs(5),
            send(
                app(recorder.clone(), ProxyConfig::default(), [127, 0, 0, 1]),
                request,
            ),
        )
        .await
        .expect("answered without the body");
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(recorder.refused.lock().is_empty());
    }

    #[tokio::test]
    async fn test_http_web_pages_can_read_every_answer() {
        // Answers of the handler: a CORS header it set itself is replaced, never repeated.
        for (status, retry_after) in [(200, None), (401, None), (429, Some("7")), (503, None)] {
            let mut set = vec![(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("https://other.example"),
            )];
            set.extend(retry_after.map(|s| (header::RETRY_AFTER, HeaderValue::from_static(s))));
            let handler = Arc::new(Fixed {
                status,
                headers: set,
            });
            let (got, headers, _) = send(
                app(handler, ProxyConfig::default(), [127, 0, 0, 1]),
                Request::get("/v1/abc/feed")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await;
            assert_eq!(got.as_u16(), status);
            assert_exposed(&headers, got.as_str());
            assert_eq!(
                headers
                    .get(header::RETRY_AFTER)
                    .map(|v| v.to_str().expect("text")),
                retry_after
            );
        }
        // Requests the transport refuses.
        let streamed = futures_util::stream::iter([Ok::<_, std::io::Error>(vec![0u8; 65_537])]);
        for (name, expected, request) in [
            (
                "unknown route",
                StatusCode::NOT_FOUND,
                Request::get("/v1/abc/nowhere").body(Body::empty()),
            ),
            (
                "declared length",
                StatusCode::PAYLOAD_TOO_LARGE,
                Request::post("/v1/abc/inbox")
                    .header(header::CONTENT_LENGTH, "65537")
                    .body(Body::empty()),
            ),
            (
                "streamed body",
                StatusCode::PAYLOAD_TOO_LARGE,
                Request::post("/v1/abc/inbox").body(Body::from_stream(streamed)),
            ),
        ] {
            let recorder = Arc::new(Recorder::default());
            let (status, headers, _) = send(
                app(recorder, ProxyConfig::default(), [127, 0, 0, 1]),
                request.expect("request"),
            )
            .await;
            assert_eq!(status, expected, "{name}");
            assert_exposed(&headers, name);
        }
    }

    #[tokio::test]
    async fn test_http_answer_does_not_depend_on_the_origin() {
        let mut answers = Vec::new();
        for origin in [None, Some("https://page.example"), Some("null")] {
            let mut request = Request::get("/v1/abc/identity");
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            let recorder = Arc::new(Recorder::default());
            let answer = send(
                app(recorder, ProxyConfig::default(), [127, 0, 0, 1]),
                request.body(Body::empty()).expect("request"),
            )
            .await;
            // No credentials, and nothing a cache would have to keep apart.
            assert_exposed(&answer.1, "the two headers only");
            assert!(!answer.1.contains_key(header::VARY));
            answers.push(answer);
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0], answers[2]);
    }

    #[tokio::test]
    async fn test_http_serve_answers_a_web_page() {
        let recorder = Arc::new(Recorder::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!(
            "http://{}/v1/abc/feed",
            listener.local_addr().expect("addr")
        );
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(
            listener,
            router(recorder.clone(), ProxyConfig::default()),
            async {
                let _ = stop_rx.await;
            },
        ));
        let client = reqwest::Client::new();
        let asked = client
            .request(reqwest::Method::OPTIONS, &url)
            .header(header::ORIGIN, "https://page.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "dispatch-identity,dispatch-signature",
            )
            .send()
            .await
            .expect("preflight");
        assert_eq!(asked.status(), StatusCode::NO_CONTENT);
        assert_eq!(asked.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(cors_headers(asked.headers()).len(), 4);
        assert!(!asked.headers().contains_key(header::CONTENT_TYPE));
        assert!(recorder.handled.lock().is_empty());
        let answer = client
            .get(&url)
            .header(header::ORIGIN, "https://page.example")
            .send()
            .await
            .expect("answer");
        assert_eq!(answer.status(), StatusCode::OK);
        assert_exposed(answer.headers(), "over a socket");
        assert_eq!(answer.bytes().await.expect("body").as_ref(), b"{}");
        assert_eq!(recorder.handled.lock().len(), 1);
        drop(client);
        let _ = stop_tx.send(());
        timeout(Duration::from_secs(5), server)
            .await
            .expect("server stops")
            .expect("server task")
            .expect("server");
    }
}
