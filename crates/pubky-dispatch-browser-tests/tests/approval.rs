//! An app in a real browser is approved by the real signer over a relay, and finishes after a
//! reload with nothing but what it saved (Dispatch wire 3.10.1). The page is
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{App, World};
use pubky_dispatch_client::approval::ApprovalLink;
use pubky_dispatch_client::testing::ScriptedDispatch;
use pubky_dispatch_client::transport::{Header, Request as DispatchRequest, TimeoutClass};
use pubky_dispatch_core::enc;
use pubky_dispatch_signer::ApprovalOutcome;
use serde::Deserialize;
use signer_relay::Host;
use support::browser::Setup;
use support::relay::Relay;
use support::{Answer, Request, serve};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// The longest the test waits for the page or the signer.
const LIMIT: Duration = Duration::from_secs(60);

const PAGE: &str = "<!doctype html><script type=\"module\">\
    import init from \"/approval_page.js\"; await init();</script>";

/// The page's own origin: its files, and what the test tells it and hears from it.
struct Site {
    setup: Arc<Setup>,
    relay: Arc<Relay>,
    relay_url: String,
    issuer: String,
    dispatch: Arc<ScriptedDispatch>,
    /// How many requests the relay had seen at each load of the page.
    loads: Mutex<Vec<usize>>,
    /// What the page reports: the path it posts to, and the body.
    reports: mpsc::UnboundedSender<(String, String)>,
}

impl Site {
    fn answer(&self, request: Request) -> Answer {
        let typed = |kind: &str, body: &[u8]| Answer {
            headers: format!("content-type: {kind}\r\n"),
            ..Answer::new(200, body)
        };
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/") => {
                self.loads.lock().unwrap().push(self.relay.log().len());
                typed("text/html", PAGE.as_bytes())
            }
            ("GET", "/approval_page.js") => typed("text/javascript", &self.setup.script),
            ("GET", "/approval_page_bg.wasm") => typed("application/wasm", &self.setup.wasm),
            ("GET", "/relay") => Answer::new(200, self.relay_url.as_str()),
            ("GET", "/issuer") => Answer::new(200, self.issuer.as_str()),
            ("POST", "/dispatch") => self.dispatch(&request.body),
            ("POST", "/link" | "/done" | "/failed") => {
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

/// The body of the page's next report, which has to be `expected`.
async fn report(reports: &mut mpsc::UnboundedReceiver<(String, String)>, expected: &str) -> String {
    let next = timeout(LIMIT, reports.recv()).await;
    let (path, body) = next.expect("the page reports in time").unwrap();
    assert!(path != "/failed", "the page failed: {body}");
    assert_eq!(path, expected);
    body
}

#[tokio::test]
async fn test_browser_approval_finishes_after_a_reload() {
    let Some(setup) = Setup::from_env().map(Arc::new) else {
        return;
    };
    let world = World::new();
    // The page goes by the browser's clock, so the identity does too.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    world.clock.set_ms(now.as_millis().try_into().unwrap());
    let (mut signer, _store) = world.enrolled().await;
    let (relay, relay_url) = Relay::start();
    let (sender, mut reports) = mpsc::unbounded_channel();
    let site = Arc::new(Site {
        setup: Arc::clone(&setup),
        relay: Arc::clone(&relay),
        relay_url,
        issuer: world.key.id(),
        dispatch: Arc::clone(&world.dispatch),
        loads: Mutex::default(),
        reports: sender,
    });
    let serving = Arc::clone(&site);
    let origin = serve(move |request| serving.answer(request));
    let _browser = setup.open(&format!("{origin}/"));

    // The user hands the link the page shows to the signer, and approves.
    let link = report(&mut reports, "/link").await;
    let host = Host::new();
    let review = signer.review_link(&link).unwrap();
    let approved = timeout(LIMIT, signer.approve_link(review, &host)).await;
    assert_eq!(approved.unwrap().unwrap(), ApprovalOutcome::Completed);

    // The page joined before it saved the acceptance, and still has it after the reload.
    let accepted = report(&mut reports, "/done").await;
    let asked = ApprovalLink::parse(&link).unwrap();
    let asked = asked.request().body();
    assert_eq!(accepted, enc::app_id(&asked.signing_key));
    let app = world.dispatch.app(&asked.app_id);
    assert!(app.record.is_some() && app.receive_key.is_some());
    assert_eq!(host.granted(), 1);

    let loads = site.loads.lock().unwrap().clone();
    let [_, reloaded] = loads[..] else {
        panic!("the page loaded {} times", loads.len());
    };
    let log = relay.log();
    let (before, after) = log.split_at(reloaded);
    let paths = |log: &[(String, String)], method: &str| -> Vec<String> {
        let sent = log.iter().filter(|(m, _)| m == method);
        sent.map(|(_, path)| path.clone()).collect()
    };
    // Everything was read before the reload, and deleted after it.
    let (read, deleted) = (paths(before, "GET"), paths(after, "DELETE"));
    assert!(paths(before, "DELETE").is_empty(), "deleted too early");
    assert!(paths(after, "GET").is_empty(), "read again");
    // Each message was deleted once: the pieces first, and last the message that names them,
    // which the page had to read first.
    let posted: BTreeSet<_> = paths(before, "POST").into_iter().collect();
    assert!(posted.len() > 2, "the claim fits a single piece");
    assert_eq!(deleted.len(), posted.len());
    assert!(deleted.iter().cloned().collect::<BTreeSet<_>>() == posted);
    assert!(deleted.last() == read.first(), "the root wasn't the last");
    assert_eq!(relay.kept(), 0);
}
