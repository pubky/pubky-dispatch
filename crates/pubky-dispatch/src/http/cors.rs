//! Cross-origin requests from web pages (Dispatch wire 7.1).
//!
//! A page of any origin may call the service and read its answers. Nothing here depends on
//! the request's origin, and no answer allows credentials: a request is authenticated by its
//! signature alone. The headers are outside the response signature, as `Retry-After` is.

use std::sync::LazyLock;

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
};
use pubky_dispatch_core::http::{RECEIVED_HEADERS, header as dispatch_header};

/// Every origin, for `Access-Control-Allow-Origin`.
const ANY_ORIGIN: HeaderValue = HeaderValue::from_static("*");

/// The methods of the routes (Dispatch wire 7.4).
const ALLOW_METHODS: HeaderValue = HeaderValue::from_static("GET, POST, PUT, DELETE");

/// How long a browser may keep a preflight's answer, in seconds.
const MAX_AGE: HeaderValue = HeaderValue::from_static("7200");

/// The request headers a page may send: the signed ones and the body's type.
static ALLOW_HEADERS: LazyLock<HeaderValue> = LazyLock::new(|| {
    let mut names = RECEIVED_HEADERS.to_vec();
    names.push(header::CONTENT_TYPE.as_str());
    name_list(&names)
});

/// The response headers a page may read.
static EXPOSE_HEADERS: LazyLock<HeaderValue> = LazyLock::new(|| {
    name_list(&[
        dispatch_header::SERVICE_SIGNATURE,
        dispatch_header::SERVER_TIME,
        dispatch_header::HEAD,
        dispatch_header::RETRY_AFTER,
    ])
});

/// `names` as one header value. Header names always make a valid one, so the empty value,
/// which allows nothing, is never used.
fn name_list(names: &[&str]) -> HeaderValue {
    HeaderValue::try_from(names.join(", ")).unwrap_or(HeaderValue::from_static(""))
}

/// Whether `request` is a browser's preflight, on any path (Dispatch wire 7.1). Any other
/// `OPTIONS` request is an unknown route.
pub(super) fn is_preflight(request: &Request) -> bool {
    request.method() == Method::OPTIONS
        && request.headers().contains_key(header::ORIGIN)
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// The answer to every preflight: unsigned, without a body, and the same whatever the
/// preflight asks about (Dispatch wire 7.1).
pub(super) fn preflight_answer() -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, ANY_ORIGIN);
    headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, ALLOW_METHODS);
    headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, ALLOW_HEADERS.clone());
    headers.insert(header::ACCESS_CONTROL_MAX_AGE, MAX_AGE);
    response
}

/// Let a page read `response` and the headers the Dispatch sets on it (Dispatch wire 7.1).
pub(super) fn expose(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, ANY_ORIGIN);
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        EXPOSE_HEADERS.clone(),
    );
}
