//! A Pubky Auth relay inbox on loopback, and the host's side of an approval by a sign-in link.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use inbox_http::{Client, Method, RequestBuilder};
use pubky_dispatch_client::approval::{ApprovalLink, Error, InboxHttp};
use pubky_dispatch_core::enc;
use pubky_dispatch_signer::{ApprovalHost, GrantOutcome};
use url::Url;

use crate::common::App;

/// How the relay answers a POST.
#[derive(Clone, Copy)]
pub enum Answer {
    Stored,
    /// Stores the message and closes the connection without an answer.
    Lost,
    /// Stores nothing, with this status and `Retry-After` in seconds.
    Refused(u16, Option<u64>),
}

pub struct Relay {
    pub url: String,
    pub posts: Mutex<Answer>,
    pub messages: Mutex<HashMap<String, Vec<u8>>>,
    /// Every request, in order: its method, channel and body.
    pub log: Mutex<Vec<(String, String, Vec<u8>)>>,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Relay {
    pub fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let relay = Arc::new(Self {
            url: format!("http://{addr}/inbox/"),
            posts: Mutex::new(Answer::Stored),
            messages: Mutex::default(),
            log: Mutex::default(),
            addr,
            stop: Arc::clone(&stop),
            thread: Mutex::new(None),
        });
        let serving = Arc::downgrade(&relay);
        let handle = std::thread::spawn(move || {
            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Some(relay) = serving.upgrade() else {
                    break;
                };
                // A caller that gave up closes the connection.
                let _ = relay.serve(stream);
                drop(relay);
            }
        });
        *relay.thread.lock().unwrap() = Some(handle);
        relay
    }

    fn serve(&self, stream: TcpStream) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let mut parts = line.split(' ').map(str::to_owned);
        let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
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
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        self.log
            .lock()
            .unwrap()
            .push((method.clone(), path.clone(), body.clone()));
        let answer = *self.posts.lock().unwrap();
        let mut messages = self.messages.lock().unwrap();
        let (status, retry, found) = match (method.as_str(), answer) {
            ("POST", Answer::Refused(status, retry)) => (status, retry, Vec::new()),
            ("POST", answer) => {
                messages.insert(path, body);
                if matches!(answer, Answer::Lost) {
                    return Ok(());
                }
                (200, None, Vec::new())
            }
            ("GET", _) => match messages.get(&path) {
                Some(body) => (200, None, body.clone()),
                None => (408, None, Vec::new()),
            },
            _ => {
                messages.remove(&path);
                (200, None, Vec::new())
            }
        };
        drop(messages);
        let retry = retry.map_or(String::new(), |s| format!("retry-after: {s}\r\n"));
        let length = found.len();
        let mut stream = stream;
        stream.write_all(
            format!(
                "HTTP/1.1 {status} answer\r\ncontent-length: {length}\r\n{retry}connection: close\r\n\r\n"
            )
            .as_bytes(),
        )?;
        stream.write_all(&found)
    }

    /// The requests with `method` so far. One the client gave up on may still wait to be
    /// read: the relay reads them in order, so all of them are in once it answers one more.
    pub fn count(&self, method: &str) -> usize {
        let address = Url::parse(&self.url).unwrap();
        let mut stream = TcpStream::connect(&*address.socket_addrs(|| None).unwrap()).unwrap();
        stream.write_all(b"SYNC /sync HTTP/1.1\r\n\r\n").unwrap();
        stream.read_to_end(&mut Vec::new()).unwrap();
        let log = self.log.lock().unwrap();
        log.iter().filter(|(m, ..)| m == method).count()
    }

    /// The sign-in link of `app` over this relay, naming `signer` if given.
    pub fn link(&self, app: &App, signer: Option<&str>) -> String {
        let mut url = Url::parse("pubkyauth://signin_grant").unwrap();
        url.query_pairs_mut()
            .append_pair("caps", &app.auth.caps)
            .append_pair("relay", &self.url)
            .append_pair("cid", &app.auth.client_id)
            .append_pair("cpk", &enc::pubky_id(&app.auth.client_key))
            .append_pair("secret", &enc::b64(&app.auth.secret));
        if let Some(signer) = signer {
            url.query_pairs_mut().append_pair("spk", signer);
        }
        let request = serde_json::to_vec(&app.request).unwrap();
        ApprovalLink::attach(url.as_str(), &request, None).unwrap()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.get_mut().ok().and_then(Option::take)
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = TcpStream::connect(self.addr);
            let _ = handle.join();
        }
    }
}

/// What the host does when asked for a grant.
pub type Grant = Box<dyn Fn() -> Option<GrantOutcome> + Send + Sync>;

/// The host: its relay client, and the grants it was asked for.
pub struct Host {
    client: Client,
    /// Requests to the relay fail before they are sent.
    pub offline: Mutex<bool>,
    /// The host never contacts this relay.
    pub forbids_relay: Mutex<bool>,
    /// Every grant asked for, as its link and capabilities.
    pub grants: Mutex<Vec<(String, String)>>,
    /// Answers a grant; `None` never answers.
    pub grant: Mutex<Grant>,
    /// Told when a grant isn't answered.
    pub stuck: tokio::sync::Notify,
}

impl Host {
    pub fn new() -> Self {
        // A workspace build gives this client TLS, which needs a provider even for plain HTTP.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let none = inbox_http::redirect::Policy::none();
        Self {
            client: Client::builder().redirect(none).build().unwrap(),
            offline: Mutex::new(false),
            forbids_relay: Mutex::new(false),
            grants: Mutex::default(),
            grant: Mutex::new(Box::new(|| Some(GrantOutcome::Done))),
            stuck: tokio::sync::Notify::new(),
        }
    }

    pub fn answer(&self, grant: impl Fn() -> Option<GrantOutcome> + Send + Sync + 'static) {
        *self.grant.lock().unwrap() = Box::new(grant);
    }

    pub fn granted(&self) -> usize {
        self.grants.lock().unwrap().len()
    }
}

impl InboxHttp for Host {
    async fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, Error> {
        if *self.forbids_relay.lock().unwrap() {
            return Err(Error::InvalidInbox);
        }
        if *self.offline.lock().unwrap() {
            return Err(Error::Unavailable);
        }
        Ok(self.client.request(method, url))
    }
}

impl ApprovalHost for Host {
    async fn approve_grant(&self, link: &str, caps: &str) -> GrantOutcome {
        self.grants
            .lock()
            .unwrap()
            .push((link.to_owned(), caps.to_owned()));
        let answer = (self.grant.lock().unwrap())();
        match answer {
            Some(outcome) => outcome,
            None => {
                self.stuck.notify_one();
                std::future::pending().await
            }
        }
    }
}
