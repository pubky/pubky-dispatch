//! A sign-in relay on loopback for the host programs (Dispatch wire 3.10.1).

use crate::{SignerFfiError, fixture_sample_app_request};
use pubky_dispatch_client::approval::ApprovalLink;
use pubky_dispatch_core::{enc, sig::SignedDoc};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use url::Url;

/// The largest message the relay takes: more than one piece of a claim.
const MAX_BODY: usize = 1 << 16;

/// A relay that counts the messages posted to it, until the process ends (Dispatch wire 3.10.1).
#[derive(uniffi::Object)]
pub struct FixtureRelay {
    url: String,
    port: u16,
    inbox: Arc<Mutex<Inbox>>,
}

impl Drop for FixtureRelay {
    fn drop(&mut self) {
        crate::relay::unregister_test_relay_port(self.port);
    }
}

#[cfg(test)]
impl FixtureRelay {
    pub(crate) fn url(&self) -> &str {
        &self.url
    }
}

#[derive(Default)]
struct Inbox {
    refusing: bool,
    /// Each channel posted to, with the number of messages it took.
    posted: BTreeMap<String, u64>,
}

impl fmt::Debug for FixtureRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureRelay(..)")
    }
}

fn failed(what: &str) -> SignerFfiError {
    SignerFfiError::Unknown {
        reason: format!("fixture relay: {what}"),
    }
}

#[uniffi::export]
impl FixtureRelay {
    /// Start a relay that takes every message (Dispatch wire 3.10.1).
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, SignerFfiError> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| failed("bind"))?;
        let address = listener.local_addr().map_err(|_| failed("address"))?;
        let port = address.port();
        let inbox = Arc::<Mutex<Inbox>>::default();
        let serving = Arc::clone(&inbox);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // A caller that gave up closes the connection.
                let _ = serve(&serving, stream);
            }
        });
        crate::relay::register_test_relay_port(port);
        Ok(Arc::new(Self {
            url: format!("http://{address}/inbox/"),
            port,
            inbox,
        }))
    }

    /// The sign-in link over this relay of the app of [`fixture_sample_app_request`]
    /// (Dispatch wire 3.10.1).
    pub fn sign_in_link(&self, with_grant_paths: bool) -> Result<String, SignerFfiError> {
        let sample = fixture_sample_app_request(with_grant_paths)?;
        let key: [u8; 32] = (sample.auth.client_key.try_into()).map_err(|_| failed("client"))?;
        let request = serde_json::to_vec(&SignedDoc::from(sample.request))
            .map_err(|_| failed("app request"))?;
        let mut url = Url::parse("pubkyauth://signin_grant").map_err(|_| failed("sign-in URL"))?;
        url.query_pairs_mut()
            .append_pair("caps", &sample.auth.caps)
            .append_pair("relay", &self.url)
            .append_pair("cid", &sample.auth.client_id)
            .append_pair("cpk", &enc::pubky_id(&key))
            .append_pair("secret", &enc::b64(&sample.auth_secret));
        ApprovalLink::attach(url.as_str(), &request, None).map_err(|_| failed("sign-in link"))
    }

    /// Whether the relay fails to take any message from now on. It asks for no pause before the
    /// next, which the scripted service's clock would never see end.
    pub fn refuse_posts(&self, refusing: bool) {
        locked(&self.inbox).refusing = refusing;
    }

    /// The number of messages it took.
    pub fn posts(&self) -> u64 {
        locked(&self.inbox).posted.values().sum()
    }

    /// The number of channels it took messages on. A claim's pieces are on channels its box
    /// names, so the same box posted again adds none (Dispatch wire 3.10.1).
    pub fn channels(&self) -> u64 {
        u64::try_from(locked(&self.inbox).posted.len()).unwrap_or(u64::MAX)
    }
}

fn locked(inbox: &Mutex<Inbox>) -> MutexGuard<'_, Inbox> {
    inbox.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Answer the one request of `stream`.
fn serve(inbox: &Mutex<Inbox>, mut stream: TcpStream) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut words = line.split(' ');
    let (Some(method), Some(path)) = (words.next(), words.next()) else {
        return Ok(());
    };
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        if header.trim().is_empty() {
            break;
        }
        if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; length.min(MAX_BODY)];
    reader.read_exact(&mut body)?;
    let status = {
        let mut inbox = locked(inbox);
        match method {
            "POST" if inbox.refusing => 500,
            "POST" => {
                *inbox.posted.entry(path.into()).or_default() += 1;
                200
            }
            // The host programs read no message.
            "GET" => 408,
            _ => 200,
        }
    };
    write!(
        stream,
        "HTTP/1.1 {status} answer\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )
}
