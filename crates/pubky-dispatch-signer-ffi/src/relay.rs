//! The HTTPS client of a sign-in link's relay (Dispatch wire 3.10.1).
//!
//! The link names the relay, so nothing of its address is trusted: only HTTPS on port 443 is
//! used, a host with any address that isn't public is refused, and neither redirects nor
//! proxies are followed. The client carries its own TLS provider and root certificates: a
//! host app installs none.

use inbox_http::dns::{Addrs, Name, Resolve, Resolving};
use inbox_http::redirect::Policy;
use inbox_http::{Client, ClientBuilder, Method, RequestBuilder};
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::approval::{Error as RelayError, InboxHttp};
use pubky_dispatch_core::net::{UrlUse, check_addresses, check_url};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

/// The time a connection to the relay may take. The delivery bounds the whole request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Refuses a host with any address that isn't public, and returns only the addresses it
/// checked, so the client connects to no other.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let ips: Vec<IpAddr> = found.iter().map(SocketAddr::ip).collect();
            check_addresses(&ips)?;
            let addrs: Addrs = Box::new(found.into_iter());
            Ok(addrs)
        })
    }
}

/// Prepares the requests to the relays that sign-in links name.
pub(crate) struct RelayClient {
    client: Client,
    /// Reaches the test relay on loopback, over plain HTTP.
    #[cfg(feature = "test-fixtures")]
    loopback: Client,
}

impl RelayClient {
    pub(crate) fn new() -> Result<Self, TransportError> {
        Ok(Self {
            client: built(
                builder()?
                    .https_only(true)
                    .dns_resolver(Arc::new(PublicOnly)),
            )?,
            #[cfg(feature = "test-fixtures")]
            loopback: built(builder()?)?,
        })
    }
}

fn builder() -> Result<ClientBuilder, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| TransportError::Other(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT))
}

fn built(builder: ClientBuilder) -> Result<Client, TransportError> {
    builder
        .build()
        .map_err(|error| TransportError::Other(error.without_url().to_string()))
}

impl InboxHttp for RelayClient {
    async fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, RelayError> {
        #[cfg(feature = "test-fixtures")]
        if url.scheme() == "http" && url.host_str() == Some("127.0.0.1") {
            return Ok(self.loopback.request(method, url));
        }
        // An address literal reaches no resolver, so it is checked here.
        check_url(url.as_str(), &UrlUse::Relay).map_err(|_| RelayError::Unavailable)?;
        Ok(self.client.request(method, url))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[tokio::test]
    async fn test_relay_client_takes_public_https_only() {
        let client = RelayClient::new().unwrap();
        for refused in [
            "http://relay.example/inbox/a",
            "https://relay.example:8443/inbox/a",
            "https://127.0.0.1/inbox/a",
            "https://[::1]/inbox/a",
            "https://10.0.0.7/inbox/a",
        ] {
            let request = client.request(Method::POST, refused.parse().unwrap());
            assert!(
                matches!(request.await, Err(RelayError::Unavailable)),
                "{refused}"
            );
        }
        let url = "https://relay.example/inbox/a".parse().unwrap();
        assert!(client.request(Method::POST, url).await.is_ok());
    }

    #[tokio::test]
    async fn test_relay_client_resolves_no_private_address() {
        let name = "localhost".parse().unwrap();
        assert!(PublicOnly.resolve(name).await.is_err());
    }

    // A host app installs no TLS provider for the process: the client starts its handshake
    // without one.
    #[tokio::test]
    async fn test_relay_client_brings_its_own_tls() {
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/inbox/a", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut hello = [0; 6];
            listener.accept().unwrap().0.read_exact(&mut hello).unwrap();
            hello
        });
        let client = built(builder().unwrap()).unwrap();
        assert!(client.get(url).send().await.is_err());
        let hello = server.join().unwrap();
        // A TLS handshake record that holds a ClientHello.
        assert_eq!((hello[0], hello[1], hello[5]), (22, 3, 1));
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    }
}
