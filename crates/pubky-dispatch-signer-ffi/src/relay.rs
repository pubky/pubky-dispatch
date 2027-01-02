//! The HTTPS client of a sign-in link's relay (Dispatch wire 3.10.1).
//!
//! The link names the relay, so nothing of its address is trusted: only HTTPS on port 443 is
//! used, a host with any address that isn't public is refused, and neither redirects nor
//! proxies are followed. The client carries its own TLS provider and root certificates: a
//! host app installs none.

use inbox_http::dns::{Addrs, Name, Resolve, Resolving};
use inbox_http::redirect::Policy;
use inbox_http::{Client, ClientBuilder, Method, RequestBuilder};
use pubky_dispatch_client::approval::{Error as RelayError, InboxHttp};
use pubky_dispatch_core::net::{UrlUse, check_addresses, check_url};
#[cfg(feature = "test-fixtures")]
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "test-fixtures")]
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Semaphore;
use url::{Host, Url};

use crate::SignerFfiError;
use crate::runtime::RELAY_LOOKUPS;

/// The time a connection to the relay may take. The delivery bounds the whole request.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The time one deletion may take. It only clears what expires at the relay anyway, inside the
/// signer's call, so a relay that doesn't answer holds that call no longer.
const DELETE_TIMEOUT: Duration = Duration::from_secs(3);

/// The system's lookup of a host's addresses, which blocks and can't be stopped.
fn system_lookup(host: &str) -> io::Result<Vec<SocketAddr>> {
    Ok((host, 0).to_socket_addrs()?.collect())
}

/// Refuses a host with any address that isn't public, and returns only the addresses it
/// checked, so the client connects to no other.
struct PublicOnly {
    lookup: fn(&str) -> io::Result<Vec<SocketAddr>>,
    /// One for each lookup that may hold a blocking thread ([`RELAY_LOOKUPS`]).
    places: Arc<Semaphore>,
}

impl PublicOnly {
    fn new(lookup: fn(&str) -> io::Result<Vec<SocketAddr>>) -> Self {
        let places = Arc::new(Semaphore::new(RELAY_LOOKUPS));
        Self { lookup, places }
    }
}

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let (lookup, places) = (self.lookup, Arc::clone(&self.places));
        Box::pin(async move {
            let place = places.acquire_owned().await?;
            let found = tokio::task::spawn_blocking(move || {
                // Held until the lookup has ended, whoever still waits for it.
                let _place = place;
                lookup(&host)
            })
            .await??;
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
    /// The one client of the process, so that every call shares its lookups' places.
    pub(crate) fn shared() -> Result<&'static Self, SignerFfiError> {
        static SHARED: OnceLock<RelayClient> = OnceLock::new();
        if let Some(client) = SHARED.get() {
            return Ok(client);
        }
        let built = Self::new()?;
        Ok(SHARED.get_or_init(|| built))
    }

    fn new() -> Result<Self, SignerFfiError> {
        Ok(Self {
            client: built(
                builder()?
                    .https_only(true)
                    .dns_resolver(Arc::new(PublicOnly::new(system_lookup))),
            )?,
            #[cfg(feature = "test-fixtures")]
            loopback: built(builder()?)?,
        })
    }
}

/// The bindings' own fault, never the Dispatch's or the relay's.
fn unbuilt() -> SignerFfiError {
    SignerFfiError::Unknown {
        reason: "the relay's client can't be built".into(),
    }
}

/// Bound loopback ports of live [`crate::FixtureRelay`] instances.
#[cfg(feature = "test-fixtures")]
static TEST_RELAY_PORTS: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

#[cfg(feature = "test-fixtures")]
pub(crate) fn register_test_relay_port(port: u16) {
    TEST_RELAY_PORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(port);
}

#[cfg(feature = "test-fixtures")]
pub(crate) fn unregister_test_relay_port(port: u16) {
    TEST_RELAY_PORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&port);
}

/// Whether `url` targets a live [`crate::FixtureRelay`] on loopback over plain HTTP.
#[cfg(feature = "test-fixtures")]
fn is_test_relay(url: &Url) -> bool {
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return false;
    }
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    TEST_RELAY_PORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(&port)
}

/// Refuse a sign-in `link` whose relay the client never contacts, before the user reviews the
/// app. The relay is checked as it stands in the link, and has to parse to the same host and
/// port: the host's Pubky client reads the link again for the grant.
pub(crate) fn check_relay(link: &str) -> Result<(), SignerFfiError> {
    if names_public_relay(link) {
        return Ok(());
    }
    Err(SignerFfiError::InvalidInput {
        reason: "the sign-in link's relay isn't allowed".into(),
    })
}

fn names_public_relay(link: &str) -> bool {
    let Ok(link) = Url::parse(link) else {
        return false;
    };
    let Some((_, relay)) = link.query_pairs().find(|(name, _)| name == "relay") else {
        return false;
    };
    let Ok(url) = Url::parse(&relay) else {
        return false;
    };
    #[cfg(feature = "test-fixtures")]
    if is_test_relay(&url) {
        return true;
    }
    let Ok(checked) = check_url(&relay, &UrlUse::Relay) else {
        return false;
    };
    let host = match url.host() {
        Some(Host::Domain(name)) => name.to_owned(),
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_string(),
        None => return false,
    };
    host == checked.host && url.port_or_known_default() == Some(checked.port)
}

fn builder() -> Result<ClientBuilder, SignerFfiError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| unbuilt())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT))
}

fn built(builder: ClientBuilder) -> Result<Client, SignerFfiError> {
    builder.build().map_err(|_| unbuilt())
}

impl InboxHttp for RelayClient {
    async fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, RelayError> {
        let deletes = method == Method::DELETE;
        #[cfg(feature = "test-fixtures")]
        let client = if is_test_relay(&url) {
            &self.loopback
        } else {
            // An address literal reaches no resolver, so it is checked here too. It stays
            // refused, so this ends the approval ([`InboxHttp::request`]).
            check_url(url.as_str(), &UrlUse::Relay).map_err(|_| RelayError::InvalidInbox)?;
            &self.client
        };
        #[cfg(not(feature = "test-fixtures"))]
        let client = {
            // An address literal reaches no resolver, so it is checked here too. It stays
            // refused, so this ends the approval ([`InboxHttp::request`]).
            check_url(url.as_str(), &UrlUse::Relay).map_err(|_| RelayError::InvalidInbox)?;
            &self.client
        };
        let request = client.request(method, url);
        Ok(if deletes {
            request.timeout(DELETE_TIMEOUT)
        } else {
            request
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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
                matches!(request.await, Err(RelayError::InvalidInbox)),
                "{refused}"
            );
        }
        let url = "https://relay.example/inbox/a".parse().unwrap();
        assert!(client.request(Method::POST, url).await.is_ok());
    }

    #[tokio::test]
    async fn test_relay_client_resolves_no_private_address() {
        let name = "localhost".parse().unwrap();
        let resolver = PublicOnly::new(system_lookup);
        assert!(resolver.resolve(name).await.is_err());
    }

    #[tokio::test]
    async fn test_relay_client_keeps_a_lookups_place_until_it_ended() {
        static BEGUN: AtomicUsize = AtomicUsize::new(0);
        static LET_GO: AtomicBool = AtomicBool::new(false);
        fn held_lookup(_: &str) -> io::Result<Vec<SocketAddr>> {
            BEGUN.fetch_add(1, Ordering::SeqCst);
            while !LET_GO.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(vec![([1, 1, 1, 1], 0).into()])
        }
        let begun = |count| async move {
            while BEGUN.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let resolver = PublicOnly::new(held_lookup);
        let resolve = || resolver.resolve("relay.example".parse().unwrap());
        let given_up: Vec<_> = (0..RELAY_LOOKUPS)
            .map(|_| tokio::spawn(resolve()))
            .collect();
        begun(RELAY_LOOKUPS).await;
        for lookup in given_up {
            lookup.abort();
            assert!(lookup.await.is_err_and(|error| error.is_cancelled()));
        }
        // Nobody waits for the two any more, and they still hold their places.
        let next = tokio::spawn(resolve());
        tokio::time::sleep(Duration::from_millis(100)).await;
        let while_held = BEGUN.load(Ordering::SeqCst);
        LET_GO.store(true, Ordering::SeqCst);
        assert_eq!(while_held, RELAY_LOOKUPS);
        assert!(next.await.unwrap().is_ok());
        assert_eq!(BEGUN.load(Ordering::SeqCst), RELAY_LOOKUPS + 1);
    }

    #[tokio::test]
    async fn test_relay_client_gives_only_a_deletion_a_time_of_its_own() {
        let client = RelayClient::new().unwrap();
        for (method, time) in [(Method::POST, None), (Method::DELETE, Some(DELETE_TIMEOUT))] {
            let url = "https://relay.example/inbox/a".parse().unwrap();
            let request = client.request(method, url).await.unwrap().build().unwrap();
            assert_eq!(request.timeout(), time.as_ref());
        }
    }

    #[test]
    fn test_relay_client_is_built_once_and_its_failure_is_no_service_error() {
        let shared = || std::ptr::from_ref(RelayClient::shared().unwrap());
        assert_eq!(shared(), shared());
        let unbuilt = built(builder().unwrap().user_agent("not\na header")).unwrap_err();
        assert!(matches!(unbuilt, SignerFfiError::Unknown { .. }));
    }

    #[test]
    fn test_relay_of_a_link_is_public_https_in_one_spelling() {
        let checked = |relay: &str| {
            let mut link = Url::parse("pubkyauth://signin_grant").unwrap();
            link.query_pairs_mut()
                .append_pair("secret", "hidden")
                .append_pair("relay", relay);
            check_relay(link.as_str())
        };
        for taken in [
            "https://relay.example/inbox/",
            "https://Relay.example:443/inbox",
            "https://1.1.1.1/inbox/",
            "https://[2606:4700::1111]/inbox/",
        ] {
            assert!(checked(taken).is_ok(), "{taken}");
        }
        for refused in [
            "http://relay.example/inbox/",
            "https://relay.example:8443/inbox/",
            "https://user@relay.example/inbox/",
            "https://relay.example./inbox/",
            "https://127.0.0.1/inbox/",
            "https://10.0.0.7/inbox/",
            "https://[::1]/inbox/",
            // Each parses to an allowed host in another spelling.
            "https://1.1/inbox/",
            "https://0x08080808/inbox/",
            "https://r\u{e9}lay.example/inbox/",
            "https://relay\t.example/inbox/",
        ] {
            let Err(SignerFfiError::InvalidInput { reason }) = checked(refused) else {
                panic!("{refused} was taken");
            };
            assert!(!reason.contains("hidden") && !reason.contains("inbox"));
        }
        assert!(check_relay("pubkyauth://signin_grant?secret=hidden").is_err());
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

    #[cfg(feature = "test-fixtures")]
    #[tokio::test]
    async fn test_relay_loopback_bypass_is_scoped_to_live_fixture_relays() {
        let client = RelayClient::new().unwrap();
        let link_for = |relay_url: &str| {
            let mut link = Url::parse("pubkyauth://signin_grant").unwrap();
            link.query_pairs_mut()
                .append_pair("secret", "hidden")
                .append_pair("relay", relay_url);
            link.to_string()
        };

        // Keep an unregistered loopback listener bound so no live FixtureRelay can claim
        // its port concurrently while this test runs.
        let unregistered = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unregistered_port = unregistered.local_addr().unwrap().port();
        let unregistered_url: Url = format!("http://127.0.0.1:{unregistered_port}/inbox/a")
            .parse()
            .unwrap();
        assert!(matches!(
            client.request(Method::POST, unregistered_url.clone()).await,
            Err(RelayError::InvalidInbox)
        ));
        assert!(check_relay(&link_for(unregistered_url.as_str())).is_err());

        // A live FixtureRelay's bound URL is accepted while alive and enforces
        // DELETE_TIMEOUT on DELETE requests; userinfo on the same port is refused.
        let relay = crate::FixtureRelay::new().unwrap();
        let live_url: Url = format!("{}a", relay.url()).parse().unwrap();
        let live_link = relay.sign_in_link(true).unwrap();
        assert!(check_relay(&live_link).is_ok());

        let post = client
            .request(Method::POST, live_url.clone())
            .await
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(post.timeout(), None);

        let delete = client
            .request(Method::DELETE, live_url.clone())
            .await
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(delete.timeout(), Some(&DELETE_TIMEOUT));

        let with_userinfo: Url = format!(
            "http://user@127.0.0.1:{}/inbox/a",
            live_url.port_or_known_default().unwrap()
        )
        .parse()
        .unwrap();
        assert!(matches!(
            client.request(Method::POST, with_userinfo).await,
            Err(RelayError::InvalidInbox)
        ));

        // Dropping the FixtureRelay unregisters its port so both check_relay and
        // RelayClient::request refuse it again.
        drop(relay);
        assert!(matches!(
            client.request(Method::POST, live_url).await,
            Err(RelayError::InvalidInbox)
        ));
        assert!(check_relay(&live_link).is_err());
        drop(unregistered);
    }
}
