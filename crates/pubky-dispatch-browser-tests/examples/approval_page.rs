//! An app in a browser page that is approved over a Pubky Auth inbox (Dispatch wire 3.10.1).
//!
//! `tests/approval.rs` serves the page, tells it each step to take, and plays everything around
//! it: the relay, the signer and the Dispatch. The page asks for the approval, accepts it, saves
//! the acceptance with the receipt and reloads. After that it deletes the messages, with nothing
//! but what was saved.

#[cfg(not(target_arch = "wasm32"))]
fn main() {}

#[cfg(target_arch = "wasm32")]
fn main() {
    page::start();
}

#[cfg(target_arch = "wasm32")]
mod page {
    use std::error::Error as StdError;
    use std::sync::Arc;
    use std::time::Duration;

    use js_sys::{Array, Date, Promise, Uint8Array};
    use pubky_dispatch_client::TransportError;
    use pubky_dispatch_client::app::{
        App, AppConfig, AppEnv, HomeserverReader, JoinRequest, LocalWrite, MissedEntries, Protocol,
        ReceivedMessage, ResendNeeded, StoreFailure,
    };
    use pubky_dispatch_client::approval::{
        ApprovalLink, Error, Inbox, InboxRelay, Receipt, RelayBody, RelayRequest, RelayResponse,
    };
    use pubky_dispatch_client::clock::Clock;
    use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
    use pubky_dispatch_client::transport::{BoxFuture, Header, Request, Response, Transport};
    use pubky_dispatch_core::enc;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::message::Message;
    use pubky_dispatch_core::records::{
        AppCert, AppRequest, AppRequestBody, ApprovalClaim, AuthRequest, app_record_path,
    };
    use serde::de::DeserializeOwned;
    use serde::{Deserialize, Serialize};
    use tokio::sync::{mpsc, oneshot};
    use url::Url;
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::{JsFuture, spawn_local};
    use web_sys::{
        AbortController, ReadableStreamDefaultReader, ReadableStreamReadResult, ReferrerPolicy,
        RequestCache, RequestCredentials, RequestInit, RequestRedirect, Storage, Window,
    };

    /// Where `localStorage` keeps the approval.
    const SAVED: &str = "approval";

    /// Where `localStorage` keeps the receipt of the last message a [`Step`] read.
    const RECEIPT: &str = "receipt";

    /// How long one read waits for the claim. The page reads again until it is there.
    const READ_WAIT: Duration = Duration::from_secs(10);

    /// A failure as the test shows it: without the link, a channel or the claim.
    type Failure = Box<dyn StdError>;

    /// The approval across loads, in one item of `localStorage`, so each write is all or
    /// nothing.
    #[derive(Serialize, Deserialize)]
    struct Saved {
        link: String,
        keys: AppKeys,
        accepted: Option<Accepted>,
    }

    /// The acceptance, and what is left to delete for it.
    #[derive(Serialize, Deserialize)]
    struct Accepted {
        issuer: String,
        app_id: String,
        receipt: Receipt,
    }

    /// What the test asks of the page. It hears how each step ended.
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Step {
        /// Read the message of an inbox once, and save its receipt.
        Read {
            relay: String,
            secret: [u8; 32],
            wait_ms: u64,
        },
        /// Delete the message of the saved receipt, and save how far that got.
        Acknowledge { relay: String, secret: [u8; 32] },
        /// Ask for an approval and accept it. Then the page reloads, and the next load takes the
        /// next step. `issuer` is the identity that the completed sign-in authenticated, which
        /// the test stands for.
        Approve { relay: String, issuer: String },
        /// Delete the messages of the saved acceptance, and tell the App ID it is for.
        CleanUp,
        /// Tell whether an acceptance is saved.
        Accepted,
        /// Reload the page. The next load takes the next step.
        Reload,
    }

    pub fn start() {
        // A panic ends the page's code. The message may quote data, so only its place is told.
        std::panic::set_hook(Box::new(|info| {
            let place = info.location().map(ToString::to_string).unwrap_or_default();
            let _ = request("POST", "/failed", Some(&format!("a panic at {place}")));
        }));
        spawn_local(async {
            if let Err(failure) = take_steps().await {
                let _ = call("POST", "/failed", Some(&failure.to_string())).await;
            }
        });
    }

    async fn take_steps() -> Result<(), Failure> {
        loop {
            let step = call("GET", "/step", None).await?;
            let ended = match serde_json::from_str(&step).map_err(|_| "the step doesn't read")? {
                Step::Read {
                    relay,
                    secret,
                    wait_ms,
                } => {
                    let inbox = Inbox::new(Url::parse(&relay)?, secret)?;
                    let wait = Duration::from_millis(wait_ms);
                    match inbox.read(&FetchRelay, wait).await {
                        Ok(Some(delivery)) => {
                            save(RECEIPT, &delivery.receipt)?;
                            "delivered".into()
                        }
                        Ok(None) => "pending".into(),
                        Err(error) => describe(&error),
                    }
                }
                Step::Acknowledge { relay, secret } => {
                    let mut receipt: Receipt = load(RECEIPT)?.ok_or("no receipt is saved")?;
                    let inbox = Inbox::new(Url::parse(&relay)?, secret)?;
                    let done = inbox.acknowledge(&FetchRelay, &mut receipt).await;
                    save(RECEIPT, &receipt)?;
                    done.map_or_else(|error| describe(&error), |()| "deleted".into())
                }
                Step::Approve { relay, issuer } => match approve(&relay, issuer).await {
                    Ok(()) => return Ok(()),
                    Err(failure) => failure.to_string(),
                },
                Step::CleanUp => clean_up().await?,
                Step::Accepted => {
                    let saved: Option<Saved> = load(SAVED)?;
                    saved.is_some_and(|s| s.accepted.is_some()).to_string()
                }
                Step::Reload => return reload(),
            };
            call("POST", "/ended", Some(&ended)).await?;
        }
    }

    /// The error, and how long the page has to wait because of it.
    fn describe(error: &Error) -> String {
        match error.backoff() {
            Some(backoff) => format!("{error:?}, wait {backoff:?}"),
            None => format!("{error:?}"),
        }
    }

    /// Ask for the approval, show the link and accept what comes.
    async fn approve(relay: &str, issuer: String) -> Result<(), Failure> {
        let asked = ask(relay)?;
        save(SAVED, &asked)?;
        call("POST", "/link", Some(&asked.link)).await?;
        accept(asked, issuer).await
    }

    /// Make the app's keys and the link that asks for its approval over `relay`.
    fn ask(relay: &str) -> Result<Saved, Failure> {
        let keys = AppKeys::generate()?;
        let auth = AuthRequest {
            client_id: "app.example".into(),
            client_key: IdentityKey::generate()?.public(),
            caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
            secret: enc::random_bytes()?,
        };
        let body = AppRequestBody::new(&keys, vec!["notes".into()], &auth);
        let request = AppRequest::sign(&keys, body)?;
        let mut grant = Url::parse("pubkyauth://signin_grant")?;
        grant
            .query_pairs_mut()
            .append_pair("caps", &auth.caps)
            .append_pair("relay", relay)
            .append_pair("cid", &auth.client_id)
            .append_pair("cpk", &enc::pubky_id(&auth.client_key))
            .append_pair("secret", &enc::b64(&auth.secret));
        let request = serde_json::to_vec(request.signed())?;
        Ok(Saved {
            link: ApprovalLink::attach(grant.as_str(), &request, None)?,
            keys,
            accepted: None,
        })
    }

    /// Read the claim, join with it, save the acceptance with the receipt, and reload.
    async fn accept(asked: Saved, issuer: String) -> Result<(), Failure> {
        let link = ApprovalLink::parse(&asked.link)?;
        let delivery = loop {
            if let Some(delivery) = link.inbox().read(&FetchRelay, READ_WAIT).await? {
                break delivery;
            }
        };
        let identity = enc::pubky_key(&issuer)?;
        let claim = ApprovalClaim::from_plaintext(&delivery.claim)?;
        let approval = claim.verify(&identity, link.auth())?.to_vec();
        let join = JoinRequest {
            identity,
            keys: asked.keys.clone(),
            request: link.request().clone(),
            approval,
        };
        // An app keeps this store across loads. The test follows the approval alone.
        let env = AppEnv {
            store: StoreHandle::inline(Arc::new(MemoryStore::new())),
            transport: Arc::new(TestTransport),
            clock: Arc::new(PageClock),
            homeserver: Arc::new(NoHomeserver),
            homeserver_writer: None,
        };
        let protocol: Arc<dyn Protocol> = Arc::new(Notes);
        App::join(env, protocol, AppConfig::default(), join).await?;
        let accepted = Saved {
            accepted: Some(Accepted {
                issuer,
                app_id: asked.keys.app_id(),
                receipt: delivery.receipt,
            }),
            ..asked
        };
        save(SAVED, &accepted)?;
        reload()
    }

    fn reload() -> Result<(), Failure> {
        let reload = window()?.location().reload();
        reload.map_err(|_| "the page doesn't reload".into())
    }

    /// Delete the messages of an accepted approval, then forget its secrets.
    async fn clean_up() -> Result<String, Failure> {
        let saved: Saved = load(SAVED)?.ok_or("no approval is saved")?;
        let mut accepted = saved.accepted.ok_or("reloaded before the acceptance")?;
        let link = ApprovalLink::parse(&saved.link)?;
        link.inbox()
            .acknowledge(&FetchRelay, &mut accepted.receipt)
            .await?;
        storage()?
            .remove_item(SAVED)
            .map_err(|_| "storage failed")?;
        Ok(accepted.app_id)
    }

    fn window() -> Result<Window, &'static str> {
        web_sys::window().ok_or("no window")
    }

    fn storage() -> Result<Storage, &'static str> {
        window()?.local_storage().ok().flatten().ok_or("no storage")
    }

    fn save(name: &str, value: &impl Serialize) -> Result<(), Failure> {
        storage()?
            .set_item(name, &serde_json::to_string(value)?)
            .map_err(|_| "storage failed".into())
    }

    fn load<T: DeserializeOwned>(name: &str) -> Result<Option<T>, Failure> {
        let saved = storage()?.get_item(name).map_err(|_| "storage failed")?;
        // A parser's error may quote what it read.
        let read = saved.map(|saved| serde_json::from_str(&saved)).transpose();
        read.map_err(|_| "what was saved doesn't read".into())
    }

    /// Start a request to the test's own server.
    fn request(method: &str, path: &str, body: Option<&str>) -> Result<Promise, &'static str> {
        let init = RequestInit::new();
        init.set_method(method);
        if let Some(body) = body {
            init.set_body(&body.into());
        }
        Ok(window()?.fetch_with_str_and_init(path, &init))
    }

    /// The answer of the test's own server.
    async fn call(method: &str, path: &str, body: Option<&str>) -> Result<String, Failure> {
        let failed = || format!("{method} {path} failed");
        let answer = JsFuture::from(request(method, path, body)?).await;
        let answer: web_sys::Response = answer.map_err(|_| failed())?.unchecked_into();
        if !answer.ok() {
            return Err(failed().into());
        }
        let text = JsFuture::from(answer.text().map_err(|_| failed())?).await;
        let text = text.map_err(|_| failed())?.as_string();
        text.ok_or_else(|| failed().into())
    }

    /// Runs `work`, whose JavaScript values can't leave this thread, behind a future that is
    /// `Send`. Dropping that future drops `work`.
    fn bridge<T: Send + 'static>(
        work: impl Future<Output = T> + 'static,
    ) -> BoxFuture<'static, Result<T, oneshot::error::RecvError>> {
        let (mut done, result) = oneshot::channel();
        spawn_local(async move {
            tokio::select! {
                biased;
                () = done.closed() => {}
                value = work => {
                    let _ = done.send(value);
                }
            }
        });
        Box::pin(result)
    }

    /// Clears its timer when dropped. After the end it changes nothing.
    struct ClearOnDrop(i32);

    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            if let Ok(window) = window() {
                window.clear_timeout_with_handle(self.0);
            }
        }
    }

    fn timer(ms: u64) -> BoxFuture<'static, ()> {
        // `setTimeout` takes a signed 32-bit number and fires at once above it.
        let ms = i32::try_from(ms).unwrap_or(i32::MAX);
        let ended = bridge(async move {
            let mut _clear = None;
            let set = Promise::new(&mut |resolve, _| {
                if let Ok(window) = window() {
                    let id =
                        window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
                    _clear = id.ok().map(ClearOnDrop);
                }
            });
            let _ = JsFuture::from(set).await;
        });
        Box::pin(async move {
            let _ = ended.await;
        })
    }

    fn now_ms() -> u64 {
        Date::now() as u64
    }

    /// The relay, by `fetch`.
    struct FetchRelay;

    impl InboxRelay for FetchRelay {
        fn send(&self, request: RelayRequest) -> BoxFuture<'_, Result<RelayResponse, Error>> {
            let answer = bridge(fetch(request));
            Box::pin(async move { answer.await.unwrap_or(Err(Error::Unavailable)) })
        }

        fn sleep(&self, ms: u64) -> BoxFuture<'_, ()> {
            timer(ms)
        }

        fn now_ms(&self) -> u64 {
            now_ms()
        }
    }

    /// Ends its `fetch` when dropped, wherever that is. After the end it changes nothing.
    struct AbortOnDrop(AbortController);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// The test's relay is on loopback, over HTTP. The client takes such a URL, so a production
    /// host first refuses, with `Error::InvalidInbox`, all but HTTPS URLs of relays it allows.
    async fn fetch(request: RelayRequest) -> Result<RelayResponse, Error> {
        // A failed `fetch` rejects with an error that may name the URL: none is passed on.
        let unavailable = |_| Error::Unavailable;
        let abort = AbortOnDrop(AbortController::new().map_err(unavailable)?);
        let init = RequestInit::new();
        init.set_method(request.method());
        init.set_redirect(RequestRedirect::Error);
        init.set_credentials(RequestCredentials::Omit);
        init.set_cache(RequestCache::NoStore);
        init.set_referrer_policy(ReferrerPolicy::NoReferrer);
        init.set_signal(Some(&abort.0.signal()));
        let window = window().map_err(|_| Error::Unavailable)?;
        let sent = window.fetch_with_str_and_init(request.url().as_str(), &init);
        let answer: web_sys::Response = JsFuture::from(sent)
            .await
            .map_err(unavailable)?
            .unchecked_into();

        let (chunks, body) = mpsc::channel(1);
        if let Some(stream) = answer.body() {
            spawn_local(read_body(
                stream.get_reader().unchecked_into(),
                chunks,
                abort,
            ));
        }
        Ok(RelayResponse {
            status: answer.status(),
            url: answer.url(),
            headers: headers(&answer),
            body: Box::new(FetchBody(body)),
        })
    }

    /// The headers CORS lets the page read.
    fn headers(answer: &web_sys::Response) -> Vec<Header> {
        let entries = js_sys::try_iter(&answer.headers()).ok().flatten();
        entries
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let entry: Array = entry.ok()?.unchecked_into();
                let (name, value) = (entry.get(0).as_string()?, entry.get(1).as_string()?);
                Some(Header::new(&name, &value))
            })
            .collect()
    }

    /// Hands over each chunk as it arrives, until the end, a failure or the caller's drop.
    async fn read_body(
        reader: ReadableStreamDefaultReader,
        chunks: mpsc::Sender<Result<Vec<u8>, Error>>,
        _abort: AbortOnDrop,
    ) {
        loop {
            let read = tokio::select! {
                biased;
                () = chunks.closed() => return,
                read = JsFuture::from(reader.read()) => read,
            };
            let chunk = match read.map(JsCast::unchecked_into::<ReadableStreamReadResult>) {
                Ok(read) if read.get_done() == Some(true) => return,
                Ok(read) => Ok(Uint8Array::new(&read.get_value()).to_vec()),
                Err(_) => Err(Error::Unavailable),
            };
            let failed = chunk.is_err();
            if chunks.send(chunk).await.is_err() || failed {
                return;
            }
        }
    }

    struct FetchBody(mpsc::Receiver<Result<Vec<u8>, Error>>);

    impl RelayBody for FetchBody {
        fn chunk(&mut self) -> BoxFuture<'_, Result<Option<Vec<u8>>, Error>> {
            Box::pin(async { self.0.recv().await.transpose() })
        }
    }

    /// The way to the Dispatch: the test's own server hands each request to it.
    struct TestTransport;

    impl Transport for TestTransport {
        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            let failed = || TransportError::Other("the test's server didn't answer".into());
            let answer = bridge(async move {
                let request = serde_json::json!({
                    "method": request.method,
                    "origin": request.origin,
                    "path_and_query": request.path_and_query,
                    "headers": request.headers,
                    "body": request.body,
                });
                let answer = call("POST", "/dispatch", Some(&request.to_string())).await;
                serde_json::from_str(&answer.map_err(|_| failed())?).map_err(|_| failed())
            });
            Box::pin(async move { answer.await.unwrap_or_else(|_| Err(failed())) })
        }

        fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
            timer(ms)
        }
    }

    struct PageClock;

    impl Clock for PageClock {
        fn now_ms(&self) -> u64 {
            now_ms()
        }
    }

    /// The app reads no Homeserver in this test.
    struct NoHomeserver;

    impl HomeserverReader for NoHomeserver {
        fn get(
            &self,
            _: [u8; 32],
            _: String,
            _: Option<u64>,
        ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
            Box::pin(async { Err(TransportError::Connect("no Homeserver here".into())) })
        }
    }

    /// The protocol of the signer's fixtures, as far as an app joins with it: it takes no
    /// messages.
    struct Notes;

    impl Protocol for Notes {
        fn name(&self) -> String {
            "notes".into()
        }

        fn has_keys(&self, _: &str) -> bool {
            true
        }

        fn sent_between_own_apps(&self, _: &str) -> bool {
            false
        }

        fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
            Err("no message is taken".into())
        }

        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }

        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Err("no message is taken".into())
        }

        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }

        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
    }
}
