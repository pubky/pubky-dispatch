//! What a run showed: every request, its answer, and the outcomes the flow noted.
//!
//! Two runs of one flow never give the same bytes: keys, nonces and signatures differ. So a
//! [`Trace`] keeps, for each request and answer, the facts that should be the same against
//! any Dispatch that follows the wire format:
//!
//! - who called, the method, and the path with each known ID replaced by its name;
//! - the status and, of an error, its `code` (Dispatch wire 7.6);
//! - which answer headers are present, and what a signed head in `Dispatch-Head` says;
//! - of each JSON body, every member's name and type, the length of each array, and the
//!   value of each integer, boolean and time. Both runs use one set of key seeds and one
//!   clock, so sequence numbers, versions, counters and service times must agree;
//! - of each string, its value where it is too short to be key material (under [`SHORT`]
//!   characters: positions, scope names, item types) or where the member is one of the wire
//!   format's fixed words ([`WORDS`]);
//! - of every other string (a key, a hash, a signature, an ID without a name), its length
//!   and which string of the run it is: the same value gets the same number wherever it
//!   shows. The values differ from run to run, so the comparison doesn't compare the
//!   numbers themselves; it checks that two strings are the same in one run exactly where
//!   they are the same in the other ([`crate::compare`]). A `prev` that isn't the hash
//!   delivered before, a head whose `chain_hash` isn't the proof's, or a listed certificate
//!   that isn't the one the record carries, shows;
//! - inside each signed document and each base64url JSON value, the same facts again.
//!
//! What this can't tell: a long string a Dispatch makes itself, echoing nothing a party sent
//! (a chain hash, an item hash, a signature of its own), that is wrong from its first
//! appearance and repeated consistently wherever the right one would show. Two runs read
//! alike then. [`crate::check`] verifies those the harness has the means to verify, in both
//! runs; the rest is checked only as far as the client and the signer check it.
//!
//! An error's `message` is for people (Dispatch wire 7.6): it isn't kept.
//!
//! Member order is free (Dispatch wire 1.1), so a reader never depends on it, and it isn't
//! kept either.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use pubky_dispatch::http::route::route;
use pubky_dispatch_client::TransportError;
use pubky_dispatch_client::transport::{BoxFuture, FirstSend, Request, Response, Transport};
use pubky_dispatch_core::enc::unb64;
use pubky_dispatch_core::http::header;
use pubky_dispatch_core::time::parse_rfc3339;
use serde_json::Value;

use crate::check::Checker;
use crate::{HarnessError, lock};

/// The members whose string value is one of the wire format's fixed words or a name the
/// flow chose, kept by value whatever its length: error codes, document kinds, operations,
/// policies, origins, scopes and message kinds.
pub const WORDS: [&str; 14] = [
    "accepts",
    "admission",
    "caps",
    "code",
    "kind",
    "op",
    "origin",
    "permissions",
    "scopes",
    "state",
    "status",
    "step",
    "type",
    "url",
];

/// Strings shorter than this are kept by value: no key, hash, signature or ID of the wire
/// format is this short in text (the shortest, a kid, is 11 characters).
pub const SHORT: usize = 11;

/// What starts the name of a fact that holds a check of [`crate::check`] that failed. The
/// comparison reports every such fact, also one both runs show.
pub const VIOLATION: &str = "violation";

/// The fact that says which key an answer's signature verified with.
const SIGNED_WITH: &str = "answer signed with";

/// The answer headers whose presence is kept (Dispatch wire 7.1).
const HEADERS: [&str; 4] = [
    header::HEAD,
    header::SERVER_TIME,
    header::SERVICE_SIGNATURE,
    header::RETRY_AFTER,
];

/// The names of the IDs a run uses: Pubky IDs and App IDs, each replaced by its name
/// wherever it shows, so two runs with different keys read alike.
#[derive(Debug, Default)]
pub struct Names {
    names: Mutex<BTreeMap<String, String>>,
}

impl Names {
    /// Call `id` (a Pubky ID or an App ID, as text) `name` from now on. Naming it so again
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// When `name` already stands for another ID, or `id` already has another name: two
    /// IDs under one name would read as one in the trace.
    pub fn add(&self, id: &str, name: &str) -> Result<(), HarnessError> {
        let mut names = lock(&self.names);
        if let Some((other, _)) = names.iter().find(|(_, held)| *held == name)
            && other != id
        {
            return Err(HarnessError::Setup(format!(
                "the name {name} already stands for another ID"
            )));
        }
        if let Some(held) = names.get(id)
            && held != name
        {
            return Err(HarnessError::Setup(format!(
                "the ID named {name} is already named {held}"
            )));
        }
        names.insert(id.to_owned(), name.to_owned());
        Ok(())
    }

    /// The name of `id`, if it has one.
    pub fn of(&self, id: &str) -> Option<String> {
        lock(&self.names).get(id).cloned()
    }

    /// `text` with every `/`-separated segment that is a known ID replaced by `{name}`.
    fn path(&self, text: &str) -> String {
        text.split('/')
            .map(|segment| match self.of(segment) {
                Some(name) => format!("{{{name}}}"),
                None => segment.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// One line of a trace: a request with its answer, or an outcome the flow noted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// What the line is about: `"<caller> <METHOD> <path>"` for a request, with IDs replaced
    /// by names, or `"outcome <name>"`.
    pub label: String,
    /// The facts kept, by where each was found, such as `status`, `header dispatch-head` or
    /// `body.head.seq`.
    pub facts: BTreeMap<String, String>,
    /// For a request, the service's name of the call it routes to
    /// ([`pubky_dispatch::http::route::Call::name`]); `None` for an outcome and for a request
    /// to no route. Not compared: the label says as much.
    pub call: Option<&'static str>,
}

/// Everything one run showed, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    /// The lines.
    pub lines: Vec<Line>,
}

impl std::fmt::Display for Trace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, line) in self.lines.iter().enumerate() {
            writeln!(f, "{index:3} {}", line.label)?;
            for (fact, value) in &line.facts {
                writeln!(f, "      {fact} = {value}")?;
            }
        }
        Ok(())
    }
}

/// A [`Transport`] that sends each request on and keeps a [`Line`] of it and its answer.
pub struct Recorder {
    inner: Arc<dyn Transport>,
    names: Arc<Names>,
    checker: Arc<Checker>,
    lines: Mutex<Vec<Line>>,
    /// The number of each long string the run showed, by its value, in order of appearance.
    strings: Mutex<HashMap<String, usize>>,
    distortion: Mutex<Option<Distortion>>,
    /// The faults to apply, each once, in the order added.
    faults: Mutex<Vec<Fault>>,
    /// The different enrollments sent, in order, each as it was first sent.
    enrollments: Mutex<Vec<Request>>,
    /// The requests held back on their way: the method, and a part of the path.
    held_back: Mutex<HoldState>,
    /// Wakes requests held back when [`Recorder::let_go`] clears the hold.
    released: tokio::sync::Notify,
    /// How many requests are held back now, broadcast to waiters.
    waiting_tx: tokio::sync::watch::Sender<usize>,
}

/// A fault of the network between a party and its Dispatch, applied to the next request of
/// its method whose path contains its text. Either Dispatch can be reached through it: the
/// fault is the transport's, not the Dispatch's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The request reaches the Dispatch and is answered, and the answer is lost on its way:
    /// the caller sees a timeout. The trace keeps what the Dispatch answered.
    LoseAnswer {
        /// The method.
        method: String,
        /// A part of the path.
        path: String,
    },
    /// The request doesn't reach the Dispatch: the caller fails to connect, and nothing is
    /// applied.
    Unreachable {
        /// The method.
        method: String,
        /// A part of the path.
        path: String,
        /// How many matching requests go through first.
        after: usize,
    },
    /// The request doesn't reach the Dispatch, and an error answer comes back in its place
    /// that no key signs, as an intermediary can make one: the caller can't take it for the
    /// Dispatch's word.
    Refuse {
        /// The method.
        method: String,
        /// A part of the path.
        path: String,
        /// The status of the answer.
        status: u16,
        /// Its error `code`.
        code: String,
    },
}

impl Fault {
    fn matches(&self, request: &Request) -> bool {
        let (Fault::LoseAnswer { method, path }
        | Fault::Unreachable { method, path, .. }
        | Fault::Refuse { method, path, .. }) = self;
        request.method == *method && request.path_and_query.contains(path.as_str())
    }
}

/// Current hold rule and release counter so a new hold never re-traps an already released
/// request.
#[derive(Default)]
struct HoldState {
    active: Option<HeldBack>,
    generation: u64,
}

/// The requests held back on their way: of this method, their path containing this text.
#[derive(Clone, Debug)]
struct HeldBack {
    method: String,
    path: String,
    /// The method and path text of the request the hold begins with, until one is sent.
    begins_with: Option<(String, String)>,
    /// Whether only the next such request is held.
    only_next: bool,
    /// Whether a request was held under it yet.
    taken: bool,
}

/// The fact that says what a fault did to a request.
const FAULT: &str = "fault";

/// The fact a request's line holds until its answer comes, or its failure.
const UNANSWERED: &str = "unanswered";

/// A change made to what the trace keeps of an answer.
type Distortion = Box<dyn Fn(&Request, &mut Response) + Send + Sync>;

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Recorder({} lines)", lock(&self.lines).len())
    }
}

impl Recorder {
    /// A recorder in front of `inner`, naming IDs with `names` and verifying each answer
    /// with `checker`.
    pub fn new(inner: Arc<dyn Transport>, names: Arc<Names>, checker: Arc<Checker>) -> Self {
        Self {
            inner,
            names,
            checker,
            lines: Mutex::new(Vec::new()),
            strings: Mutex::new(HashMap::new()),
            distortion: Mutex::new(None),
            faults: Mutex::new(Vec::new()),
            enrollments: Mutex::new(Vec::new()),
            held_back: Mutex::new(HoldState::default()),
            released: tokio::sync::Notify::new(),
            waiting_tx: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Keep each answer in the trace as `distort` changes it, as if the Dispatch had answered
    /// so; the caller gets the answer unchanged. For the harness's own tests, which check
    /// that a Dispatch answering differently is noticed where the client itself accepts it.
    pub fn distort(&self, distort: impl Fn(&Request, &mut Response) + Send + Sync + 'static) {
        *lock(&self.distortion) = Some(Box::new(distort));
    }

    /// Apply `fault` to the next request it matches, once.
    pub fn fail_next(&self, fault: Fault) {
        lock(&self.faults).push(fault);
    }

    /// The `nth` enrollment sent through this recorder, from 0, as it was sent.
    pub fn enrollment(&self, nth: usize) -> Option<Request> {
        lock(&self.enrollments).get(nth).cloned()
    }

    /// Hold back every request of `method` whose path contains `path`, from now until
    /// [`Recorder::let_go`]: the caller's request waits on its way, as on a slow network,
    /// while other calls go on. For a flow in which one party's step must not overtake
    /// another's answer.
    pub fn hold_back(&self, method: &str, path: &str) {
        lock(&self.held_back).active = Some(HeldBack {
            method: method.to_owned(),
            path: path.to_owned(),
            begins_with: None,
            only_next: false,
            taken: false,
        });
    }

    /// As [`Recorder::hold_back`], from the next request of `first`'s method and path text on:
    /// those of the held kind sent before it go through. For a caller that sends the like
    /// both before and after the step the flow waits for.
    pub fn hold_back_after(&self, first: (&str, &str), method: &str, path: &str) {
        lock(&self.held_back).active = Some(HeldBack {
            method: method.to_owned(),
            path: path.to_owned(),
            begins_with: Some((first.0.to_owned(), first.1.to_owned())),
            only_next: false,
            taken: false,
        });
    }

    /// As [`Recorder::hold_back`], for the next such request only: those after it go
    /// through while it waits. For two parties' requests of one kind that race, where the
    /// flow decides which arrives first.
    pub fn hold_back_next(&self, method: &str, path: &str) {
        lock(&self.held_back).active = Some(HeldBack {
            method: method.to_owned(),
            path: path.to_owned(),
            begins_with: None,
            only_next: true,
            taken: false,
        });
    }

    /// Let the requests [`Recorder::hold_back`] holds go, and hold none back from now on.
    pub fn let_go(&self) {
        let mut state = lock(&self.held_back);
        state.active = None;
        state.generation = state.generation.wrapping_add(1);
        drop(state);
        self.released.notify_waiters();
    }

    /// How many requests are held back now.
    pub fn held_back_now(&self) -> usize {
        *self.waiting_tx.borrow()
    }

    /// Wait until at least one request is held back.
    pub async fn wait_until_held_back(&self) {
        let mut waiting = self.waiting_tx.subscribe();
        let _ = waiting.wait_for(|&count| count > 0).await;
    }

    /// Whether `request` is one to hold back: every matching one, or the first of them.
    /// Returns the hold generation that caught it.
    fn holds_back(&self, request: &Request) -> Option<u64> {
        let mut state = lock(&self.held_back);
        let generation = state.generation;
        let held = state.active.as_mut()?;
        let is = |method: &str, path: &str| {
            request.method == method && request.path_and_query.contains(path)
        };
        if let Some((method, path)) = &held.begins_with {
            if is(method, path) {
                held.begins_with = None;
            }
            return None;
        }
        if !is(&held.method, &held.path) || (held.only_next && held.taken) {
            return None;
        }
        held.taken = true;
        Some(generation)
    }

    /// How many different enrollments were sent through this recorder.
    pub fn enrollments_sent(&self) -> usize {
        lock(&self.enrollments).len()
    }

    /// The faults added and not applied yet.
    pub fn faults_left(&self) -> usize {
        lock(&self.faults).len()
    }

    /// Add an outcome line: what a party returned or raised at this point of the flow.
    /// `value` is kept as a body is, but every string by its value: a flow writes names
    /// and states there, never keys or IDs.
    pub fn outcome(&self, name: &str, value: &Value) {
        let mut facts = BTreeMap::new();
        Facts {
            names: &self.names,
            strings: &self.strings,
            out: &mut facts,
            plain: true,
        }
        .value("outcome", None, value);
        lock(&self.lines).push(Line {
            label: format!("outcome {name}"),
            facts,
            call: None,
        });
    }

    pub(crate) fn trace_len(&self) -> usize {
        lock(&self.lines).len()
    }

    pub(crate) fn requests_sent(&self) -> usize {
        lock(&self.lines)
            .iter()
            .filter(|line| !line.label.starts_with("outcome "))
            .count()
    }

    pub(crate) fn last_answer(&self, label: &str) -> Option<[String; 3]> {
        let lines = lock(&self.lines);
        let line = lines.iter().rfind(|line| line.label == label)?;
        Some(
            ["status", "body.code", SIGNED_WITH]
                .map(|name| line.facts.get(name).cloned().unwrap_or_default()),
        )
    }

    pub(crate) fn last_fact(&self, label: &str, fact: &str) -> Option<String> {
        let lines = lock(&self.lines);
        let line = lines.iter().rfind(|line| line.label == label)?;
        line.facts.get(fact).cloned()
    }

    /// The trace so far.
    pub fn trace(&self) -> Trace {
        Trace {
            lines: lock(&self.lines).clone(),
        }
    }

    /// Give a request its line, holding what was sent, and return where it is.
    fn place(
        &self,
        label: &str,
        facts: &BTreeMap<String, String>,
        call: Option<&'static str>,
    ) -> usize {
        let mut facts = facts.clone();
        facts.insert(UNANSWERED.into(), "the request is in flight".into());
        let mut lines = lock(&self.lines);
        lines.push(Line {
            label: label.to_owned(),
            facts,
            call,
        });
        lines.len() - 1
    }

    /// Put a request's finished line where [`Recorder::place`] put it.
    fn fill(&self, at: usize, line: Line) {
        if let Some(placed) = lock(&self.lines).get_mut(at) {
            *placed = line;
        }
    }

    fn label(&self, request: &Request) -> String {
        let name = |id: &str| self.names.of(id).unwrap_or_else(|| "?".to_owned());
        let caller = match (
            request.header(header::IDENTITY),
            request.header(header::APP),
        ) {
            (None, _) => "public".to_owned(),
            (Some(identity), None) => format!("{{{}}}", name(identity)),
            // An app's name carries its identity's.
            (Some(identity), Some(app)) => match self.names.of(app) {
                Some(app) => format!("{{{app}}}"),
                None => format!("{{{}/?}}", name(identity)),
            },
        };
        let (path, _) = request
            .path_and_query
            .split_once('?')
            .unwrap_or((&request.path_and_query, ""));
        format!("{caller} {} {}", request.method, self.names.path(path))
    }

    fn request_facts(&self, request: &Request, out: &mut BTreeMap<String, String>) {
        let mut facts = Facts {
            names: &self.names,
            strings: &self.strings,
            out,
            plain: false,
        };
        if let Some((_, query)) = request.path_and_query.split_once('?') {
            for pair in query.split('&').filter(|pair| !pair.is_empty()) {
                let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                let at = format!("request query {name}");
                facts.string(&at, Some(name), value);
            }
        }
        for name in [header::CERT, header::INVITE_CODE] {
            if request.header(name).is_some() {
                facts
                    .out
                    .insert(format!("request header {name}"), "present".into());
            }
        }
        facts.body("request body", &request.body);
    }

    fn answer_facts(
        &self,
        answer: &Response,
        body: Option<&Value>,
        out: &mut BTreeMap<String, String>,
    ) {
        let mut facts = Facts {
            names: &self.names,
            strings: &self.strings,
            out,
            plain: false,
        };
        facts.out.insert("status".into(), answer.status.to_string());
        for name in HEADERS {
            match answer.header(name) {
                None => {
                    facts.out.insert(format!("header {name}"), "absent".into());
                }
                Some(value) => {
                    let at = format!("header {name}");
                    facts.out.insert(at.clone(), "present".into());
                    if name != header::SERVICE_SIGNATURE {
                        facts.string(&at, None, value);
                    }
                }
            }
        }
        facts.parsed_body("body", &answer.body, body);
        if answer.status >= 400 {
            // For people, not for programs (Dispatch wire 7.6).
            facts.out.remove("body.message");
        }
    }
}

/// A request held back, counted until it goes or its caller gives it up.
struct Waiting<'a>(&'a tokio::sync::watch::Sender<usize>);

impl<'a> Waiting<'a> {
    fn count(waiting: &'a tokio::sync::watch::Sender<usize>) -> Self {
        waiting.send_modify(|count| *count += 1);
        Self(waiting)
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count = count.saturating_sub(1));
    }
}

impl Recorder {
    fn carry<'a>(
        &'a self,
        request: Request,
        first: Option<&'a FirstSend>,
    ) -> BoxFuture<'a, Result<Response, TransportError>> {
        Box::pin(async move {
            // Held back, the request isn't on its way yet: it takes its place in the trace
            // when it goes.
            if let Some(generation) = self.holds_back(&request) {
                let _waiting = Waiting::count(&self.waiting_tx);
                loop {
                    let mut notified = std::pin::pin!(self.released.notified());
                    // Register before checking `held_back` so a concurrent `let_go` cannot be
                    // missed.
                    notified.as_mut().enable();
                    {
                        let state = lock(&self.held_back);
                        if state.active.is_none() || state.generation != generation {
                            break;
                        }
                    }
                    notified.await;
                }
            }
            if let Some(first) = first {
                first.check()?;
            }
            let label = self.label(&request);
            let mut facts = BTreeMap::new();
            self.request_facts(&request, &mut facts);
            let call =
                route(&request.method, &request.path_and_query).map(|route| route.call.name());
            let sent = request.clone();
            if request.method == "POST" && request.path_and_query == "/v1/enroll" {
                let mut enrollments = lock(&self.enrollments);
                // One sent again is the same enrollment, not another, whenever it is sent:
                // its body, the signed enrollment, stays the same bytes (Dispatch wire 7.4.1
                // Errors), while the request's own signature and time are new at each run.
                if !enrollments
                    .iter()
                    .any(|kept| kept.origin == request.origin && kept.body == request.body)
                {
                    enrollments.push(request.clone());
                }
            }
            // The line takes its place now, and its answer's facts when the answer comes:
            // of two calls in flight at once, the one sent first comes first in the trace,
            // whichever is answered first.
            let at = self.place(&label, &facts, call);
            let fault = {
                let mut faults = lock(&self.faults);
                let at = faults.iter().position(|fault| fault.matches(&request));
                match at.and_then(|at| faults.get_mut(at)) {
                    // Not yet: this request goes through.
                    Some(Fault::Unreachable { after, .. }) if *after > 0 => {
                        *after -= 1;
                        None
                    }
                    _ => at.map(|at| faults.remove(at)),
                }
            };
            if let Some(Fault::Unreachable { .. }) = fault {
                facts.insert(FAULT.into(), "the request didn't reach the Dispatch".into());
                self.fill(at, Line { label, facts, call });
                return Err(TransportError::Connect(
                    "the Dispatch is unreachable".into(),
                ));
            }
            if let Some(Fault::Refuse { status, code, .. }) = &fault {
                let refusal = Response {
                    status: *status,
                    headers: Vec::new(),
                    body: serde_json::json!({ "code": code, "message": "not the dispatch's" })
                        .to_string()
                        .into_bytes(),
                };
                facts.insert(
                    FAULT.into(),
                    "an answer no key signs came back in the Dispatch's place".into(),
                );
                let body = serde_json::from_slice::<Value>(&refusal.body).ok();
                self.answer_facts(&refusal, body.as_ref(), &mut facts);
                self.fill(at, Line { label, facts, call });
                return Ok(refusal);
            }
            let answer = match first {
                Some(first) => self.inner.send_before(request, first).await,
                None => self.inner.send(request).await,
            };
            match &answer {
                Ok(answer) => {
                    let mut violations = Vec::new();
                    // The signature is of the answer as the Dispatch sent it.
                    let signed = match self.checker.signature(&sent, answer) {
                        Ok(with) => {
                            facts.insert(SIGNED_WITH.into(), with.to_string());
                            Some(with)
                        }
                        Err(violation) => {
                            violations.push(violation);
                            None
                        }
                    };
                    let mut kept = Cow::Borrowed(answer);
                    if let Some(distort) = lock(&self.distortion).as_ref() {
                        distort(&sent, kept.to_mut());
                    }
                    let body = serde_json::from_slice::<Value>(&kept.body).ok();
                    self.answer_facts(&kept, body.as_ref(), &mut facts);
                    violations.extend(self.checker.parsed_contents(
                        &sent,
                        &kept,
                        body.as_ref(),
                        signed,
                    ));
                    for (index, violation) in violations.into_iter().enumerate() {
                        facts.insert(format!("{VIOLATION} {}", index + 1), violation);
                    }
                }
                Err(error) => {
                    let kind = match error {
                        TransportError::Refused(_) => "refused",
                        TransportError::Connect(_) => "connect",
                        TransportError::Timeout => "timeout",
                        TransportError::TooLarge(_) => "too large",
                        TransportError::InvalidRequest(_) => "invalid request",
                        _ => "other",
                    };
                    facts.insert("transport error".into(), kind.into());
                }
            }
            if fault.is_some() {
                // The Dispatch answered, and the caller never sees it.
                facts.insert(FAULT.into(), "the answer was lost".into());
                self.fill(at, Line { label, facts, call });
                return Err(TransportError::Timeout);
            }
            self.fill(at, Line { label, facts, call });
            answer
        })
    }
}

impl Transport for Recorder {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        self.carry(request, None)
    }

    fn send_before<'a>(
        &'a self,
        request: Request,
        first: &'a FirstSend,
    ) -> BoxFuture<'a, Result<Response, TransportError>> {
        self.carry(request, Some(first))
    }
}

/// Collects the facts of JSON values.
struct Facts<'a> {
    names: &'a Names,
    strings: &'a Mutex<HashMap<String, usize>>,
    out: &'a mut BTreeMap<String, String>,
    /// Keep every string by its value.
    plain: bool,
}

impl Facts<'_> {
    /// The facts of a body: of its JSON, or its length when it isn't JSON.
    fn body(&mut self, at: &str, bytes: &[u8]) {
        let value = serde_json::from_slice::<Value>(bytes).ok();
        self.parsed_body(at, bytes, value.as_ref());
    }

    fn parsed_body(&mut self, at: &str, bytes: &[u8], value: Option<&Value>) {
        if bytes.is_empty() {
            self.out.insert(at.to_owned(), "empty".into());
            return;
        }
        match value {
            Some(value) => self.value(at, None, value),
            None => {
                self.out
                    .insert(at.to_owned(), format!("{} bytes, not JSON", bytes.len()));
            }
        }
    }

    /// The facts of `value`, found at `at`; `member` is its name in its object.
    fn value(&mut self, at: &str, member: Option<&str>, value: &Value) {
        match value {
            Value::Null => {
                self.out.insert(at.to_owned(), "null".into());
            }
            Value::Bool(flag) => {
                self.out.insert(at.to_owned(), format!("bool {flag}"));
            }
            Value::Number(number) => {
                self.out.insert(at.to_owned(), format!("number {number}"));
            }
            Value::String(text) => self.string(at, member, text),
            Value::Array(items) => {
                self.out
                    .insert(at.to_owned(), format!("array of {}", items.len()));
                for (index, item) in items.iter().enumerate() {
                    self.value(&format!("{at}[{index}]"), member, item);
                }
            }
            Value::Object(members) => {
                // No count: each member that only one run shows is a difference of its own.
                self.out.insert(at.to_owned(), "object".into());
                for (name, member) in members {
                    self.value(&member_path(at, name), Some(name), member);
                }
            }
        }
    }

    /// The facts of a string: a known ID's name, a time's value, the value of a short string
    /// or a fixed word, the facts of the JSON it carries in base64url (alone, or as a compact
    /// signed document's body), or its length.
    fn string(&mut self, at: &str, member: Option<&str>, text: &str) {
        if let Some(name) = self.names.of(text) {
            self.out.insert(at.to_owned(), format!("id {{{name}}}"));
        } else if parse_rfc3339(text).is_ok() {
            self.out.insert(at.to_owned(), format!("time {text}"));
        } else if self.plain
            || text.len() < SHORT
            || member.is_some_and(|member| WORDS.contains(&member))
        {
            self.out.insert(at.to_owned(), format!("text {text}"));
        } else if let Some(carried) = carried_json(text) {
            self.out
                .insert(at.to_owned(), "string carrying JSON".to_owned());
            self.value(&format!("{at}~"), None, &carried);
        } else if let Some((body, sig)) = text.split_once('.')
            && let Some(carried) = carried_json(body)
        {
            // A compact signed document (Dispatch wire 2.2).
            self.out
                .insert(at.to_owned(), "compact signed document".to_owned());
            self.long(&format!("{at} signature"), sig);
            self.value(&format!("{at}~"), None, &carried);
        } else {
            self.long(at, text);
        }
    }

    /// The fact of a long string: its length, and its number among the run's long strings,
    /// the same wherever the same value shows ([`string_number`] reads it back).
    fn long(&mut self, at: &str, text: &str) {
        let number = {
            let mut strings = lock(self.strings);
            let next = strings.len() + 1;
            *strings.entry(text.to_owned()).or_insert(next)
        };
        self.out.insert(
            at.to_owned(),
            format!("string of {}{NUMBER}{number}", text.len()),
        );
    }
}

/// Append a literal member name, escaping the separators used for arrays, carried JSON
/// and signatures as well as the dot between members and the escape character itself.
fn member_path(parent: &str, name: &str) -> String {
    let mut path = format!("{parent}.");
    for ch in name.chars() {
        match ch {
            '%' => path.push_str("%25"),
            '.' => path.push_str("%2E"),
            '[' => path.push_str("%5B"),
            ']' => path.push_str("%5D"),
            '~' => path.push_str("%7E"),
            ' ' => path.push_str("%20"),
            _ => path.push(ch),
        }
    }
    path
}

/// What sets a long string's number off from its length, as in `string of 43 #12`.
const NUMBER: &str = " #";

/// A long string's fact without its number, and the number: `("string of 43", 12)` of
/// `string of 43 #12`. `None` for any other fact.
pub fn string_number(fact: &str) -> Option<(&str, usize)> {
    let (kept, number) = fact.rsplit_once(NUMBER)?;
    if !kept.starts_with("string of ") {
        return None;
    }
    Some((kept, number.parse().ok()?))
}

/// The JSON object `text` carries in base64url, if it carries one.
fn carried_json(text: &str) -> Option<Value> {
    // The base64url of `{"`.
    if !text.starts_with("eyJ") {
        return None;
    }
    let bytes = unb64(text).ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(Value::is_object)
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_client::transport::Header;
    use pubky_dispatch_core::enc::b64;
    use serde_json::json;

    use super::*;

    fn facts_of(value: &Value) -> BTreeMap<String, String> {
        let names = Names::default();
        names
            .add("ybndrfg8ejkmcpqxot1uwisza345h769", "alice")
            .unwrap();
        let mut out = BTreeMap::new();
        let strings = Mutex::new(HashMap::new());
        Facts {
            names: &names,
            strings: &strings,
            out: &mut out,
            plain: false,
        }
        .value("body", None, value);
        out
    }

    #[test]
    fn test_facts_keep_names_types_lengths_and_plain_values() {
        let facts = facts_of(&json!({
            "seq": 7,
            "frozen": false,
            "recovery": null,
            "server_time": "2026-01-01T00:00:00.000Z",
            "identity": "ybndrfg8ejkmcpqxot1uwisza345h769",
            "code": "not_current",
            "kid": "AAAAAAAAAAA",
            "next": "1.4",
            "apps": [{"n": 1}, {"n": 2}],
        }));
        let fact = |at: &str| facts.get(at).map(String::as_str);
        assert_eq!(fact("body"), Some("object"));
        assert_eq!(fact("body.seq"), Some("number 7"));
        assert_eq!(fact("body.frozen"), Some("bool false"));
        assert_eq!(fact("body.recovery"), Some("null"));
        assert_eq!(
            fact("body.server_time"),
            Some("time 2026-01-01T00:00:00.000Z")
        );
        assert_eq!(fact("body.identity"), Some("id {alice}"));
        assert_eq!(fact("body.code"), Some("text not_current"));
        // A byte string: its length and its number in the run, never its value.
        assert_eq!(fact("body.kid"), Some("string of 11 #1"));
        // Too short to be one: its value.
        assert_eq!(fact("body.next"), Some("text 1.4"));
        assert_eq!(fact("body.apps"), Some("array of 2"));
        assert_eq!(fact("body.apps[1].n"), Some("number 2"));
    }

    #[test]
    fn test_comparison_keeps_literal_members_distinct_from_paths() {
        let trace = |value: &Value| {
            let recorder = Recorder::new(
                Arc::new(pubky_dispatch_client::transport::MockTransport::new()),
                Arc::new(Names::default()),
                Arc::new(Checker::default()),
            );
            recorder.outcome("read", value);
            recorder.trace()
        };
        for (mut value, extra) in [
            (json!({"a": {"b": 1}}), "a.b"),
            (json!({"a": [1]}), "a[0]"),
            (json!({"a.b": 1}), "a%2Eb"),
        ] {
            let original = trace(&value);
            value[extra] = json!(1);
            let differences = crate::compare::differences(&original, &trace(&value));
            assert_eq!(differences.len(), 1, "extra member {extra}");
            assert_eq!(differences[0].service, None);
            assert_eq!(differences[0].scripted.as_deref(), Some("number 1"));
        }
    }

    #[test]
    fn test_facts_read_inside_signed_documents() {
        let body = b64(br#"{"seq":3,"chain_hash":"AAAA"}"#);
        let sig = b64(&[7; 64]);
        let carrying = facts_of(&json!({ "head": { "body": body, "sig": sig } }));
        assert_eq!(
            carrying.get("body.head.body~.seq").map(String::as_str),
            Some("number 3")
        );
        assert_eq!(
            carrying.get("body.head.sig").map(String::as_str),
            Some("string of 86 #1")
        );
        let compact = facts_of(&json!({ "cert": format!("{body}.{sig}") }));
        assert_eq!(
            compact.get("body.cert").map(String::as_str),
            Some("compact signed document")
        );
        assert_eq!(
            compact.get("body.cert signature").map(String::as_str),
            Some("string of 86 #1")
        );
        assert_eq!(
            compact.get("body.cert~.seq").map(String::as_str),
            Some("number 3")
        );
    }

    #[test]
    fn test_facts_of_a_string_that_only_looks_like_carried_json() {
        // Starts like base64url JSON, and isn't: kept by its length.
        let facts = facts_of(&json!({ "value": "eyJ-not-json" }));
        assert!(carried_json("eyJ-not-json").is_none());
        assert_eq!(
            facts.get("body.value").map(String::as_str),
            Some("string of 12 #1")
        );
    }

    /// A recorder in front of a transport that answers every request `200 {}`.
    fn recorder() -> (
        Recorder,
        Arc<pubky_dispatch_client::transport::MockTransport>,
    ) {
        let inner = Arc::new(
            pubky_dispatch_client::transport::MockTransport::with_handler(|_| {
                Ok(Response {
                    status: 200,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                })
            }),
        );
        let recorder = Recorder::new(
            inner.clone(),
            Arc::new(Names::default()),
            Arc::new(Checker::default()),
        );
        (recorder, inner)
    }

    fn post(path: &str) -> Request {
        Request {
            method: "POST".into(),
            origin: "https://dispatch.example".into(),
            path_and_query: path.into(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: pubky_dispatch_client::transport::TimeoutClass::Ordinary,
        }
    }

    #[test]
    fn test_trace_queries_follow_the_last_matching_line_even_in_flight() {
        let (recorder, _) = recorder();
        let label = "public POST /unrouted";
        let check = || {
            let trace = recorder.trace();
            assert_eq!(recorder.trace_len(), trace.lines.len());
            assert_eq!(
                recorder.requests_sent(),
                trace
                    .lines
                    .iter()
                    .filter(|line| !line.label.starts_with("outcome "))
                    .count()
            );
            let last = trace.lines.iter().rfind(|line| line.label == label);
            let answer = last.map(|line| {
                let fact = |key: &str| line.facts.get(key).cloned().unwrap_or_default();
                [
                    fact("status"),
                    fact("body.code"),
                    fact("answer signed with"),
                ]
            });
            assert_eq!(recorder.last_answer(label), answer);
            for key in ["status", "body.code", UNANSWERED] {
                assert_eq!(
                    recorder.last_fact(label, key),
                    last.and_then(|line| line.facts.get(key).cloned())
                );
            }
        };
        check();
        let first = recorder.place(label, &BTreeMap::new(), None);
        recorder.fill(
            first,
            Line {
                label: label.into(),
                facts: BTreeMap::from([
                    ("status".into(), "403".into()),
                    ("body.code".into(), "text forbidden".into()),
                    (SIGNED_WITH.into(), "service".into()),
                ]),
                call: None,
            },
        );
        check();
        let next = recorder.place(label, &BTreeMap::new(), None);
        recorder.outcome("waiting", &json!(true));
        check();
        recorder.fill(
            next,
            Line {
                label: label.into(),
                facts: BTreeMap::from([("status".into(), "200".into())]),
                call: None,
            },
        );
        check();
    }

    #[tokio::test]
    async fn test_observed_body_forms_leave_the_callers_answer_unchanged() {
        for (body, expected) in [
            (None, "object"),
            (Some(&b""[..]), "empty"),
            (Some(&b"not json"[..]), "8 bytes, not JSON"),
            (Some(&br#"{"count":2}"#[..]), "object"),
        ] {
            let (recorder, _) = recorder();
            if let Some(body) = body {
                recorder.distort(move |_, answer| answer.body = body.to_vec());
            }
            let answer = recorder.send(post("/v1/abc/ops")).await.unwrap();
            assert_eq!(answer.body, b"{}");
            let trace = recorder.trace();
            let facts = &trace.lines[0].facts;
            assert_eq!(facts.get("body").map(String::as_str), Some(expected));
            assert_eq!(
                facts.get("body.count").map(String::as_str),
                body.filter(|bytes| bytes.starts_with(b"{"))
                    .map(|_| "number 2")
            );
        }
    }

    #[tokio::test]
    async fn test_fault_lost_answer_reaches_the_dispatch_and_times_out_once() {
        let (recorder, inner) = recorder();
        recorder.fail_next(Fault::LoseAnswer {
            method: "POST".into(),
            path: "/ops".into(),
        });
        // Another call isn't touched.
        assert!(recorder.send(post("/v1/abc/inbox")).await.is_ok());
        let lost = recorder.send(post("/v1/abc/ops")).await;
        assert!(matches!(lost, Err(TransportError::Timeout)), "{lost:?}");
        assert_eq!(inner.requests().len(), 2, "the Dispatch got the request");
        assert!(recorder.send(post("/v1/abc/ops")).await.is_ok(), "once");
        assert_eq!(recorder.faults_left(), 0);
        let trace = recorder.trace();
        let fact = |line: usize, fact: &str| trace.lines[line].facts.get(fact).cloned();
        assert_eq!(fact(1, "fault").as_deref(), Some("the answer was lost"));
        // The trace keeps what the Dispatch answered.
        assert_eq!(fact(1, "status").as_deref(), Some("200"));
        assert_eq!(fact(2, "fault"), None);
    }

    #[tokio::test]
    async fn test_fault_unreachable_applies_nothing() {
        let (recorder, inner) = recorder();
        recorder.fail_next(Fault::Unreachable {
            method: "POST".into(),
            path: "/ops".into(),
            after: 0,
        });
        let failed = recorder.send(post("/v1/abc/ops")).await;
        assert!(
            matches!(failed, Err(TransportError::Connect(_))),
            "{failed:?}"
        );
        assert!(inner.requests().is_empty(), "nothing reached the Dispatch");
        let trace = recorder.trace();
        assert_eq!(
            trace.lines[0].facts.get("fault").map(String::as_str),
            Some("the request didn't reach the Dispatch")
        );
        assert_eq!(trace.lines[0].facts.get("status"), None);
        assert!(recorder.send(post("/v1/abc/ops")).await.is_ok(), "once");
    }

    #[tokio::test]
    async fn test_fault_unreachable_after_lets_the_first_requests_through() {
        let (recorder, inner) = recorder();
        recorder.fail_next(Fault::Unreachable {
            method: "POST".into(),
            path: "/ops".into(),
            after: 2,
        });
        assert!(recorder.send(post("/v1/abc/ops")).await.is_ok());
        assert!(recorder.send(post("/v1/abc/ops")).await.is_ok());
        assert_eq!(recorder.faults_left(), 1);
        assert!(
            recorder.send(post("/v1/abc/ops")).await.is_err(),
            "the third"
        );
        assert_eq!(inner.requests().len(), 2);
        assert_eq!(recorder.faults_left(), 0);
    }

    #[tokio::test]
    async fn test_enrollments_sent_count_one_sent_again_at_another_time_once() {
        let (recorder, _inner) = recorder();
        let enroll = |body: &[u8], timestamp: &str| Request {
            path_and_query: "/v1/enroll".into(),
            headers: vec![Header::new(header::TIMESTAMP, timestamp)],
            body: body.to_vec(),
            ..post("/v1/enroll")
        };
        recorder.send(enroll(b"first", "1")).await.unwrap();
        recorder.send(enroll(b"first", "2")).await.unwrap();
        assert_eq!(
            recorder.enrollments_sent(),
            1,
            "the same enrollment, sent again"
        );
        assert_eq!(
            recorder.enrollment(0).map(|sent| sent.headers),
            Some(vec![Header::new(header::TIMESTAMP, "1")]),
            "kept as it was first sent"
        );
        recorder.send(enroll(b"second", "2")).await.unwrap();
        assert_eq!(recorder.enrollments_sent(), 2, "another enrollment");
    }

    #[tokio::test]
    async fn test_fault_refuse_answers_unsigned_in_the_dispatchs_place_once() {
        let (recorder, inner) = recorder();
        recorder.fail_next(Fault::Refuse {
            method: "POST".into(),
            path: "/v1/enroll".into(),
            status: 503,
            code: "unavailable".into(),
        });
        // Another call isn't touched.
        let other = recorder.send(post("/v1/abc/ops")).await.unwrap();
        assert_eq!(other.status, 200);
        let refused = recorder.send(post("/v1/enroll")).await.unwrap();
        assert_eq!(refused.status, 503);
        let body: Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(body["code"], "unavailable");
        assert!(
            refused.header(header::SERVICE_SIGNATURE).is_none(),
            "no key signs it"
        );
        assert_eq!(inner.requests().len(), 1, "it didn't reach the Dispatch");
        assert_eq!(recorder.faults_left(), 0);
        assert_eq!(
            recorder.send(post("/v1/enroll")).await.unwrap().status,
            200,
            "once"
        );
        let trace = recorder.trace();
        let fact = |line: usize, fact: &str| trace.lines[line].facts.get(fact).cloned();
        assert_eq!(
            fact(1, "fault").as_deref(),
            Some("an answer no key signs came back in the Dispatch's place")
        );
        assert_eq!(fact(1, "status").as_deref(), Some("503"));
        assert_eq!(fact(1, "body.code").as_deref(), Some("text unavailable"));
        assert_eq!(fact(1, SIGNED_WITH), None, "the checker isn't asked");
        assert_eq!(fact(2, "fault"), None);
    }

    // The recorder checks its hold before the first await. Leave the request there
    // while the test sends another request, releases the hold or drops the caller.
    fn held_post(recorder: &Recorder) -> BoxFuture<'_, Result<Response, TransportError>> {
        use futures_util::FutureExt as _;
        let mut held = recorder.send(post("/v1/abc/ops"));
        assert!(held.as_mut().now_or_never().is_none(), "ops was not held");
        // A wake without a release must leave the request waiting.
        assert!(
            held.as_mut().now_or_never().is_none(),
            "ops escaped the hold"
        );
        assert_eq!(recorder.held_back_now(), 1);
        held
    }

    async fn expect_answer(
        request: BoxFuture<'_, Result<Response, TransportError>>,
        waiting_for: &str,
    ) {
        let answer = tokio::time::timeout(std::time::Duration::from_secs(10), request)
            .await
            .expect(waiting_for);
        assert_eq!(answer.map(|answer| answer.status), Ok(200));
    }

    #[tokio::test]
    async fn test_held_back_request_goes_when_let_go_and_takes_its_place_then() {
        let (recorder, inner) = recorder();
        recorder.hold_back("POST", "/ops");
        let held = held_post(&recorder);
        expect_answer(recorder.send(post("/v1/abc/inbox")), "inbox during hold").await;
        assert_eq!(inner.requests().len(), 1, "only the inbox call arrived");
        recorder.let_go();
        expect_answer(held, "released ops request").await;
        assert_eq!(inner.requests().len(), 2);
        let labels: Vec<String> = recorder
            .trace()
            .lines
            .iter()
            .map(|line| line.label.clone())
            .collect();
        assert_eq!(
            labels,
            ["public POST /v1/abc/inbox", "public POST /v1/abc/ops"].map(String::from)
        );
        // Nothing is held back afterwards.
        expect_answer(recorder.send(post("/v1/abc/ops")), "ops after release").await;
    }

    #[tokio::test]
    async fn test_held_back_after_a_request_lets_the_like_through_before_it() {
        let (recorder, inner) = recorder();
        recorder.hold_back_after(("POST", "/revoke"), "POST", "/ops");
        expect_answer(recorder.send(post("/v1/abc/ops")), "ops before revoke").await;
        expect_answer(recorder.send(post("/v1/abc/revoke")), "revocation").await;
        let held = held_post(&recorder);
        assert_eq!(inner.requests().len(), 2);
        recorder.let_go();
        expect_answer(held, "released ops after revoke").await;
    }

    #[tokio::test]
    async fn test_held_back_next_holds_one_request_and_lets_the_like_through() {
        let (recorder, inner) = recorder();
        recorder.hold_back_next("POST", "/ops");
        let first = held_post(&recorder);
        expect_answer(recorder.send(post("/v1/xyz/ops")), "second ops during hold").await;
        let reached: Vec<String> = inner
            .requests()
            .iter()
            .map(|request| request.path_and_query.clone())
            .collect();
        assert_eq!(reached, ["/v1/xyz/ops"], "the held one hadn't arrived");
        recorder.let_go();
        expect_answer(first, "first ops after release").await;
        assert_eq!(recorder.held_back_now(), 0);
        assert_eq!(inner.requests().len(), 2);
    }

    #[tokio::test]
    async fn test_held_back_request_its_caller_gives_up_is_not_counted() {
        let (recorder, inner) = recorder();
        recorder.hold_back("POST", "/ops");
        drop(held_post(&recorder));
        assert_eq!(recorder.held_back_now(), 0);
        assert!(inner.requests().is_empty());
    }

    #[tokio::test]
    async fn test_wait_until_held_back_wakes_and_respects_cancellation() {
        use futures_util::FutureExt as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        struct RecordingWaker(AtomicUsize);

        impl Wake for RecordingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let (recorder, inner) = recorder();
        recorder.hold_back("POST", "/ops");

        let counter = Arc::new(RecordingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        let mut waiter = std::pin::pin!(recorder.wait_until_held_back());
        assert_eq!(
            waiter.as_mut().poll(&mut cx),
            Poll::Pending,
            "waiter must stay pending while nothing is held"
        );
        assert_eq!(
            counter.0.load(Ordering::SeqCst),
            0,
            "waiter must not be woken while nothing is held"
        );

        let held = held_post(&recorder);
        assert!(
            counter.0.load(Ordering::SeqCst) >= 1,
            "holding a request must wake the parked waiter"
        );
        assert_eq!(
            waiter.as_mut().poll(&mut cx),
            Poll::Ready(()),
            "waiter must complete once woken"
        );
        // Calling again while already held returns immediately.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            recorder.wait_until_held_back(),
        )
        .await
        .expect("already held returns at once");

        // Cancelling the held request clears the count and leaves subsequent waits pending.
        drop(held);
        assert_eq!(recorder.held_back_now(), 0);
        assert!(
            recorder.wait_until_held_back().now_or_never().is_none(),
            "cancelled request must clear held count"
        );
        assert!(inner.requests().is_empty());
    }

    #[test]
    fn test_outcome_keeps_strings_by_value() {
        let recorder = Recorder::new(
            Arc::new(pubky_dispatch_client::transport::MockTransport::new()),
            Arc::new(Names::default()),
            Arc::new(Checker::default()),
        );
        recorder.outcome("received", &json!({ "events": ["MessageReceived"] }));
        let trace = recorder.trace();
        assert_eq!(trace.lines[0].label, "outcome received");
        assert_eq!(
            trace.lines[0]
                .facts
                .get("outcome.events[0]")
                .map(String::as_str),
            Some("text MessageReceived")
        );
    }

    #[test]
    fn test_long_strings_are_numbered_by_value() {
        let facts = facts_of(&json!({
            "first": "AAAAAAAAAAAAAAAAAAAAAA",
            "other": "BBBBBBBBBBBBBBBBBBBBBB",
            "same": "AAAAAAAAAAAAAAAAAAAAAA",
        }));
        let fact = |at: &str| facts.get(at).map(String::as_str);
        assert_eq!(fact("body.first"), Some("string of 22 #1"));
        assert_eq!(fact("body.other"), Some("string of 22 #2"));
        assert_eq!(fact("body.same"), Some("string of 22 #1"));
        assert_eq!(string_number("string of 22 #2"), Some(("string of 22", 2)));
        assert_eq!(string_number("text 1.4"), None);
        assert_eq!(string_number("number 4"), None);
    }

    #[test]
    fn test_names_refuse_one_name_for_two_ids_and_two_names_for_one() {
        let names = Names::default();
        names.add("abc", "alice/wallet").unwrap();
        names.add("abc", "alice/wallet").unwrap();
        assert!(names.add("xyz", "alice/wallet").is_err());
        assert!(names.add("abc", "bob/wallet").is_err());
        assert_eq!(names.of("abc").as_deref(), Some("alice/wallet"));
    }

    #[test]
    fn test_names_replace_known_path_segments_only() {
        let names = Names::default();
        names.add("abc", "alice").unwrap();
        assert_eq!(
            names.path("/v1/abc/apps/xyz/keys"),
            "/v1/{alice}/apps/xyz/keys"
        );
    }
}
