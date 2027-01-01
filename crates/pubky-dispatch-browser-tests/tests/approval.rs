//! An app in a real browser is approved by the real signer over a relay, and finishes after a
//! reload with nothing but what it saved (Dispatch wire 3.10.1). When the relay or the claim
//! is at fault, the page reports it and loses nothing. The page is
//! `examples/approval_page.rs`.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../pubky-dispatch-signer/tests/common/mod.rs"]
mod common;
// Its host alone is used here: its relay serves no browser.
#[allow(dead_code)]
#[path = "../../pubky-dispatch-signer/tests/common/relay.rs"]
mod signer_relay;
mod support;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{App, World};
use pubky_dispatch_client::approval::{ApprovalLink, Inbox};
use pubky_dispatch_client::clock::{Clock, SystemClock};
use pubky_dispatch_client::testing::ScriptedDispatch;
use pubky_dispatch_client::transport::{Header, Request as DispatchRequest, TimeoutClass};
use pubky_dispatch_core::enc;
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_signer::{ApprovalOutcome, Signer};
use serde::Deserialize;
use serde_json::json;
use signer_relay::Host;
use support::browser::{Browser, Setup};
use support::relay::{Relay, Script, paths, throttled};
use support::{Answer, Request, listen, respond, serve};
use tokio::sync::mpsc;
use tokio::time::timeout;
use url::Url;

/// The longest the test waits for the page or the signer.
const LIMIT: Duration = Duration::from_secs(60);

/// A read that waits this long ends by the relay's answer: the test gives up first.
const PATIENT: Duration = Duration::from_secs(120);

/// A read that waits this long reaches the relay and then runs out of time.
const HASTY: Duration = Duration::from_secs(3);

/// The size of a claim that fits a single message.
const SMALL: usize = 110;

/// How many messages the page deletes at once.
const GROUP: usize = 6;

const PAGE: &str = "<!doctype html><script type=\"module\">\
    import init from \"/approval_page.js\"; await init();</script>";

/// The page's own origin: its files, and what the test tells it and hears from it.
struct Site {
    setup: Setup,
    relay: Arc<Relay>,
    dispatch: Arc<ScriptedDispatch>,
    /// The steps for the page, which waits for the next one.
    steps: Mutex<Receiver<String>>,
    /// How many requests the relay had seen at each load of the page.
    loads: Mutex<Vec<usize>>,
    /// Whether the browser sent this site the cookie it got from it.
    cookie: AtomicBool,
    /// What the page reports: the path it posts to, and the body.
    reports: mpsc::UnboundedSender<(String, String)>,
}

impl Site {
    fn answer(&self, request: Request) -> Answer {
        let typed = |kind: &str, body: &[u8]| Answer {
            headers: format!("content-type: {kind}\r\n"),
            ..Answer::new(200, body)
        };
        if request.header("cookie").is_some() {
            self.cookie.store(true, Ordering::Relaxed);
        }
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/") => {
                self.loads.lock().unwrap().push(self.relay.log().len());
                let mut page = typed("text/html", PAGE.as_bytes());
                // Cookies don't tell ports apart, so the relay would get it too.
                page.headers.push_str("set-cookie: session=1\r\n");
                page
            }
            ("GET", "/approval_page.js") => typed("text/javascript", &self.setup.script),
            ("GET", "/approval_page_bg.wasm") => typed("application/wasm", &self.setup.wasm),
            ("GET", "/step") => match self.steps.lock().unwrap().recv() {
                Ok(step) => Answer::new(200, step),
                // The test is over.
                Err(_) => Answer::new(404, ""),
            },
            ("POST", "/dispatch") => self.dispatch(&request.body),
            ("POST", "/link" | "/ended" | "/failed") => {
                let body = String::from_utf8(request.body).unwrap();
                let _ = self.reports.send((request.path, body));
                Answer::new(200, "")
            }
            _ => Answer::new(404, ""),
        }
    }

    /// Hand the page's request to the Dispatch.
    fn dispatch(&self, request: &[u8]) -> Answer {
        #[derive(Deserialize)]
        struct Sent {
            method: String,
            origin: String,
            path_and_query: String,
            headers: Vec<Header>,
            body: Vec<u8>,
        }
        let sent: Sent = serde_json::from_slice(request).unwrap();
        let response = self.dispatch.handle(&DispatchRequest {
            method: sent.method,
            origin: sent.origin,
            path_and_query: sent.path_and_query,
            headers: sent.headers,
            body: sent.body,
            timeout: TimeoutClass::Ordinary,
        });
        Answer::new(200, serde_json::to_vec(&response.unwrap()).unwrap())
    }
}

/// The page in a browser of its own, with a relay and a site of its own.
struct Page {
    site: Arc<Site>,
    steps: Sender<String>,
    reports: mpsc::UnboundedReceiver<(String, String)>,
    _browser: Browser,
}

impl Page {
    /// Open the page, whose app joins the Dispatch of `world`. `None` if the tests are skipped.
    fn open(world: &World) -> Option<Self> {
        let setup = Setup::from_env()?;
        let (steps, next_step) = channel();
        let (sender, reports) = mpsc::unbounded_channel();
        let site = Arc::new(Site {
            setup,
            relay: Relay::start(),
            dispatch: Arc::clone(&world.dispatch),
            steps: Mutex::new(next_step),
            loads: Mutex::default(),
            cookie: AtomicBool::new(false),
            reports: sender,
        });
        let (listener, origin) = listen();
        let serving = Arc::clone(&site);
        serve(listener, move |request, stream| {
            respond(stream, &serving.answer(request))
        });
        let browser = site.setup.open(&origin);
        Some(Self {
            site,
            steps,
            reports,
            _browser: browser,
        })
    }

    /// The body of the page's next report, which has to be `expected`.
    async fn report(&mut self, expected: &str) -> String {
        let next = timeout(LIMIT, self.reports.recv()).await;
        let (path, body) = next.expect("the page reports in time").unwrap();
        assert!(path != "/failed", "the page failed: {body}");
        assert_eq!(path, expected);
        body
    }

    /// Have the page take `step`, and return how it ended.
    async fn take(&mut self, step: serde_json::Value) -> String {
        self.steps.send(step.to_string()).unwrap();
        self.report("/ended").await
    }

    /// Have the page ask for an approval by `issuer`, and return the link it shows.
    async fn ask(&mut self, issuer: String) -> String {
        let approve = json!({ "relay": self.site.relay.url("approval"), "issuer": issuer });
        let step = json!({ "approve": approve }).to_string();
        self.steps.send(step).unwrap();
        self.report("/link").await
    }

    /// Have the page read the message of `case` once.
    async fn read(&mut self, case: &str, wait: Duration) -> String {
        let (relay, wait) = (self.site.relay.url(case), wait.as_millis() as u64);
        let read = json!({ "relay": relay, "secret": secret(case), "wait_ms": wait });
        self.take(json!({ "read": read })).await
    }

    /// Have the page delete the message of `case`, with the receipt of the last one it read.
    async fn acknowledge(&mut self, case: &str) -> String {
        let receipt = json!({ "relay": self.site.relay.url(case), "secret": secret(case) });
        self.take(json!({ "acknowledge": receipt })).await
    }

    /// Post a claim of `size` bytes to the inbox of `case`, as the signer does.
    async fn post(&self, case: &str, size: usize) {
        let inbox = Url::parse(&self.site.relay.url(case)).unwrap();
        let inbox = Inbox::new(inbox, secret(case)).unwrap();
        let sealed = inbox.seal(&vec![7; size]).unwrap();
        let host = Host::new();
        let posted = inbox.post_sealed(&host, &sealed, 100, || LIMIT).await;
        assert!(posted.is_ok());
    }

    /// The relay learned nothing about the page or its user from any request.
    fn assert_relay_is_told_nothing(&self) {
        assert!(self.site.cookie.load(Ordering::Relaxed), "no cookie is set");
        assert_eq!(self.site.relay.telling(), BTreeSet::new());
    }
}

/// The secret of the sign-in of `case`.
fn secret(case: &str) -> [u8; 32] {
    enc::hash(case.as_bytes())
}

/// Have `signer` approve the app of `link`.
async fn approve(signer: &mut Signer, link: &str) -> Host {
    let host = Host::new();
    let review = signer.review_link(link).unwrap();
    let approved = timeout(LIMIT, signer.approve_link(review, &host)).await;
    assert_eq!(approved.unwrap().unwrap(), ApprovalOutcome::Completed);
    host
}

/// An identity with an account, by the clock of the browser.
async fn enrolled() -> (World, Signer) {
    let world = World::new();
    world.clock.set_ms(SystemClock.now_ms());
    let (signer, _store) = world.enrolled().await;
    (world, signer)
}

#[tokio::test]
async fn test_browser_approval_finishes_after_a_reload() {
    let (world, mut signer) = enrolled().await;
    let Some(mut page) = Page::open(&world) else {
        return;
    };

    // The user hands the link the page shows to the signer, and approves.
    let link = page.ask(world.key.id()).await;
    let host = approve(&mut signer, &link).await;

    // The page joined before it saved the acceptance, and still has it after the reload.
    let accepted = page.take(json!("clean_up")).await;
    let asked = ApprovalLink::parse(&link).unwrap();
    let asked = asked.request().body();
    assert_eq!(accepted, enc::app_id(&asked.signing_key));
    let app = world.dispatch.app(&asked.app_id);
    assert!(app.record.is_some() && app.receive_key.is_some());
    assert_eq!(host.granted(), 1);

    let loads = page.site.loads.lock().unwrap().clone();
    let [_, reloaded] = loads[..] else {
        panic!("the page loaded {} times", loads.len());
    };
    let log = page.site.relay.log();
    let (before, after) = log.split_at(reloaded);
    // Everything was read before the reload, and deleted after it.
    let (read, deleted) = (
        paths(before, "approval", "GET"),
        paths(after, "approval", "DELETE"),
    );
    assert!(
        paths(before, "approval", "DELETE").is_empty(),
        "deleted too early"
    );
    assert!(paths(after, "approval", "GET").is_empty(), "read again");
    // Each message was deleted once: the pieces first, and last the message that names them,
    // which the page had to read first.
    let posted: BTreeSet<_> = paths(before, "approval", "POST").into_iter().collect();
    assert!(posted.len() > 2, "the claim fits a single piece");
    assert_eq!(deleted.len(), posted.len());
    assert!(deleted.iter().cloned().collect::<BTreeSet<_>>() == posted);
    assert!(deleted.last() == read.first(), "the root wasn't the last");
    assert!(page.site.relay.kept("approval").is_empty());
    page.assert_relay_is_told_nothing();
}

#[tokio::test]
async fn test_browser_approval_refuses_a_claim_of_another_identity() {
    let (world, mut signer) = enrolled().await;
    let other = enc::pubky_id(&IdentityKey::generate().unwrap().public());
    let Some(mut page) = Page::open(&world) else {
        return;
    };
    let link = page.ask(other).await;
    approve(&mut signer, &link).await;

    let refused = page.report("/ended").await;
    assert!(refused.starts_with("bad signature"), "{refused}");
    assert_eq!(page.take(json!("accepted")).await, "false");
    let asked = ApprovalLink::parse(&link).unwrap();
    let app = world.dispatch.app(&asked.request().body().app_id);
    assert!(app.record.is_none() && app.receive_key.is_none());
    let posted = page.site.relay.paths("approval", "POST");
    assert!(page.site.relay.kept("approval") == BTreeSet::from_iter(posted));
    assert!(page.site.relay.paths("approval", "DELETE").is_empty());
}

#[tokio::test]
async fn test_browser_approval_read_reports_relay_failures() {
    let Some(mut page) = Page::open(&World::new()) else {
        return;
    };
    // It answers pages of other origins too, so only the page keeps a request from it.
    let elsewhere = Relay::start();
    let location = format!("location: {}message\r\n", elsewhere.url("redirected"));
    for (case, script, outcome) in [
        (
            "found",
            Script::Status(302, location.clone()),
            "Unavailable",
        ),
        ("moved", Script::Status(307, location), "Unavailable"),
        ("unreadable", Script::WithoutCors, "Unavailable"),
        (
            "missing",
            Script::Status(404, String::new()),
            "Server { status: 404, retry_after: None }",
        ),
        (
            "busy",
            throttled(true),
            "Server { status: 429, retry_after: Some(7s) }, wait 7s",
        ),
        (
            "busy-hidden",
            throttled(false),
            "Server { status: 429, retry_after: None }, wait 1s",
        ),
    ] {
        page.post(case, SMALL).await;
        page.site.relay.script(case, script);
        assert_eq!(page.read(case, PATIENT).await, outcome, "{case}");
        // The message is still there for the next read.
        page.site.relay.script(case, Script::Keep);
        assert_eq!(page.read(case, PATIENT).await, "delivered", "{case}");
    }
    assert!(elsewhere.log().is_empty(), "a redirect was followed");
    // The relay answers 408 for a message that isn't there.
    assert_eq!(page.read("empty", PATIENT).await, "pending");
    page.assert_relay_is_told_nothing();
}

#[tokio::test]
async fn test_browser_approval_read_closes_what_it_gives_up() {
    let Some(mut page) = Page::open(&World::new()) else {
        return;
    };
    for (case, sent, wait, outcome) in [
        ("silent", None, HASTY, "pending"),
        ("stalled", Some(10), HASTY, "pending"),
        ("long", Some(2049), PATIENT, "Oversized { limit: 2048 }"),
    ] {
        page.site.relay.script(case, Script::Unfinished(sent));
        assert_eq!(page.read(case, wait).await, outcome, "{case}");
        assert!(page.site.relay.closes(case, LIMIT), "{case} is still open");
    }
}

#[tokio::test]
async fn test_browser_approval_cleanup_keeps_the_receipt_on_failure() {
    let Some(mut page) = Page::open(&World::new()) else {
        return;
    };
    let elsewhere = Relay::start();
    let location = format!("location: {}message\r\n", elsewhere.url("redirected"));
    // With how many DELETEs reach the relay.
    for (case, script, outcome, sent) in [
        (
            "found",
            Script::Status(302, location.clone()),
            "Unavailable",
            1,
        ),
        ("moved", Script::Status(307, location), "Unavailable", 1),
        ("unreadable", Script::WithoutCors, "Unavailable", 1),
        ("refused", Script::RefusePreflight, "Unavailable", 0),
        ("gone", Script::Status(404, String::new()), "deleted", 1),
    ] {
        page.post(case, SMALL).await;
        assert_eq!(page.read(case, PATIENT).await, "delivered", "{case}");
        page.site.relay.script(case, script);
        assert_eq!(page.acknowledge(case).await, outcome, "{case}");
        assert_eq!(page.site.relay.paths(case, "DELETE").len(), sent, "{case}");
        page.site.relay.script(case, Script::Keep);
        assert_eq!(page.acknowledge(case).await, "deleted", "{case}");
        assert!(page.site.relay.kept(case).is_empty(), "{case}");
    }
    assert!(elsewhere.log().is_empty(), "a redirect was followed");
    page.assert_relay_is_told_nothing();
}

#[tokio::test]
async fn test_browser_approval_cleanup_refuses_the_receipt_of_another_link() {
    let Some(mut page) = Page::open(&World::new()) else {
        return;
    };
    for case in ["other", "own"] {
        page.post(case, SMALL).await;
    }
    assert_eq!(page.read("own", PATIENT).await, "delivered");
    assert_eq!(page.acknowledge("other").await, "InvalidMessage");
    for case in ["other", "own"] {
        assert_eq!(page.site.relay.kept(case).len(), 1, "{case}");
        assert!(page.site.relay.paths(case, "DELETE").is_empty(), "{case}");
    }
    assert_eq!(page.acknowledge("own").await, "deleted");
}

#[tokio::test]
async fn test_browser_approval_cleanup_resumes_after_a_reload() {
    let Some(mut page) = Page::open(&World::new()) else {
        return;
    };
    let case = "throttled";
    // More pieces than one group, and the message that names them.
    page.post(case, 2048 * (GROUP + 2)).await;
    let posted = page.site.relay.kept(case);
    assert_eq!(page.read(case, PATIENT).await, "delivered");
    page.site.relay.script(case, Script::DeleteAtMost(GROUP));
    let throttled = page.acknowledge(case).await;
    assert_eq!(
        throttled,
        "Server { status: 429, retry_after: Some(7s) }, wait 7s"
    );
    let left = page.site.relay.kept(case);
    assert_eq!(left.len(), posted.len() - GROUP);

    page.steps.send(json!("reload").to_string()).unwrap();
    page.site.relay.script(case, Script::Keep);
    let before = page.site.relay.paths(case, "DELETE").len();
    assert_eq!(page.acknowledge(case).await, "deleted");
    assert_eq!(page.site.loads.lock().unwrap().len(), 2);
    let deleted = page.site.relay.paths(case, "DELETE").split_off(before);
    assert!(BTreeSet::from_iter(deleted.iter().cloned()) == left);
    let root = page.site.relay.paths(case, "GET").swap_remove(0);
    assert!(deleted.last() == Some(&root), "the root wasn't the last");
    assert!(page.site.relay.kept(case).is_empty());
}
