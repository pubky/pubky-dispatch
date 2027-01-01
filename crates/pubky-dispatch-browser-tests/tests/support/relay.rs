//! A Pubky Auth relay on loopback that keeps a message until it is deleted (Dispatch wire
//! 3.10.1), and lets pages of other origins use it. It serves an inbox for each case of a
//! test, `/<case>/inbox/`, and can be told how to fail there.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use super::{Answer, Request, listen, respond, serve};

/// How long a read waits for a message before `408`.
const HOLD: Duration = Duration::from_millis(500);

/// How the relay answers the requests of one case, but for a preflight, which it allows
/// unless told otherwise.
#[derive(Clone, Default)]
pub enum Script {
    /// Keeps messages until they are deleted.
    #[default]
    Keep,
    /// Answers with this status and these header lines, each ending in CRLF.
    Status(u16, String),
    /// Does its work, and answers without the headers that let the page read the answer.
    WithoutCors,
    /// Refuses the preflight.
    RefusePreflight,
    /// Deletes this many messages, then asks to wait for seven seconds.
    DeleteAtMost(usize),
    /// Never ends its answer, which is a body of this many bytes, or nothing at all.
    Unfinished(Option<usize>),
}

pub struct Relay {
    origin: String,
    scripts: Mutex<HashMap<String, Script>>,
    messages: Mutex<HashMap<String, Vec<u8>>>,
    arrived: Condvar,
    /// The method and path of every request, in order.
    log: Mutex<Vec<(String, String)>>,
    /// The headers that came with any request and tell about the page or its user.
    telling: Mutex<BTreeSet<&'static str>>,
    /// The paths of unfinished answers whose connection the caller closed.
    closed: Mutex<Vec<String>>,
    closing: Condvar,
}

/// The case a path belongs to.
fn case_of(path: &str) -> &str {
    path.split('/').nth(1).unwrap_or_default()
}

impl Relay {
    pub fn start() -> Arc<Self> {
        let (listener, origin) = listen();
        let relay = Arc::new(Self {
            origin,
            scripts: Mutex::default(),
            messages: Mutex::default(),
            arrived: Condvar::new(),
            log: Mutex::default(),
            telling: Mutex::default(),
            closed: Mutex::default(),
            closing: Condvar::new(),
        });
        let serving = Arc::clone(&relay);
        serve(listener, move |request, stream| {
            serving.answer(request, stream)
        });
        relay
    }

    /// The URL of the inbox of `case`.
    pub fn url(&self, case: &str) -> String {
        format!("{}/{case}/inbox/", self.origin)
    }

    /// Answer the requests of `case` by `script` from now on.
    pub fn script(&self, case: &str, script: Script) {
        self.scripts.lock().unwrap().insert(case.into(), script);
    }

    /// The method and path of every request so far, in order.
    pub fn log(&self) -> Vec<(String, String)> {
        self.log.lock().unwrap().clone()
    }

    /// The paths of `case` requested with `method` so far, in order.
    pub fn paths(&self, case: &str, method: &str) -> Vec<String> {
        let log = self.log.lock().unwrap();
        let sent = log
            .iter()
            .filter(|(m, path)| m == method && case_of(path) == case);
        sent.map(|(_, path)| path.clone()).collect()
    }

    /// The names of the headers that came with any request and tell about the page or its
    /// user.
    pub fn telling(&self) -> BTreeSet<&'static str> {
        self.telling.lock().unwrap().clone()
    }

    /// The paths of the messages of `case` that the relay still keeps.
    pub fn kept(&self, case: &str) -> BTreeSet<String> {
        let messages = self.messages.lock().unwrap();
        let kept = messages.keys().filter(|path| case_of(path) == case);
        kept.cloned().collect()
    }

    /// Whether the caller closes the connection of an unfinished answer of `case` within
    /// `limit`.
    pub fn closes(&self, case: &str, limit: Duration) -> bool {
        let closed = self.closed.lock().unwrap();
        let open = |closed: &mut Vec<String>| !closed.iter().any(|path| case_of(path) == case);
        let waited = self.closing.wait_timeout_while(closed, limit, open);
        !waited.unwrap().1.timed_out()
    }

    fn answer(&self, request: Request, stream: TcpStream) -> io::Result<()> {
        self.log
            .lock()
            .unwrap()
            .push((request.method.clone(), request.path.clone()));
        for name in ["cookie", "referer", "authorization"] {
            if request.header(name).is_some() {
                self.telling.lock().unwrap().insert(name);
            }
        }
        let script = self.next_script(&request);
        let preflight = request.method == "OPTIONS";
        let readable = match script {
            Script::RefusePreflight => !preflight,
            Script::WithoutCors => preflight,
            _ => true,
        };
        let allow = match request.header("origin") {
            Some(origin) if readable => format!("access-control-allow-origin: {origin}\r\n"),
            _ => String::new(),
        };
        let mut answer = match script {
            _ if preflight => Answer {
                headers: "access-control-allow-methods: GET, DELETE\r\n".into(),
                ..Answer::new(200, "")
            },
            Script::Status(status, headers) => Answer {
                headers,
                ..Answer::new(status, "")
            },
            Script::Unfinished(body) => {
                self.hold(&request.path, stream, &allow, body);
                return Ok(());
            }
            _ => self.keep(request),
        };
        answer.headers.push_str(&allow);
        respond(stream, &answer)
    }

    /// How to answer `request`, once the deletions are counted.
    fn next_script(&self, request: &Request) -> Script {
        let mut scripts = self.scripts.lock().unwrap();
        let Some(script) = scripts.get_mut(case_of(&request.path)) else {
            return Script::Keep;
        };
        if let Script::DeleteAtMost(left) = script
            && request.method == "DELETE"
        {
            let Some(after) = left.checked_sub(1) else {
                return throttled(true);
            };
            *left = after;
        }
        script.clone()
    }

    fn keep(&self, request: Request) -> Answer {
        let Request {
            method, path, body, ..
        } = request;
        match method.as_str() {
            "POST" => {
                self.messages.lock().unwrap().insert(path, body);
                self.arrived.notify_all();
                Answer::new(200, "")
            }
            "GET" => {
                let messages = self.messages.lock().unwrap();
                let missing = |kept: &mut HashMap<_, _>| !kept.contains_key(&path);
                let waited = self.arrived.wait_timeout_while(messages, HOLD, missing);
                let (messages, _) = waited.unwrap();
                match messages.get(&path) {
                    Some(message) => Answer::new(200, message.clone()),
                    None => Answer::new(408, ""),
                }
            }
            _ => match self.messages.lock().unwrap().remove(&path) {
                Some(_) => Answer::new(200, ""),
                None => Answer::new(404, ""),
            },
        }
    }

    /// Start an answer, and wait until the caller closes the connection.
    fn hold(&self, path: &str, mut stream: TcpStream, allow: &str, body: Option<usize>) {
        // The caller may close it at any point of the body.
        if body.is_none_or(|length| start_body(&mut stream, allow, length).is_ok()) {
            // It sends nothing more: this ends with the connection, by its end or an error.
            let _ = stream.read(&mut [0]);
        }
        self.closed.lock().unwrap().push(path.to_owned());
        self.closing.notify_all();
    }
}

/// Answer with `length` bytes of a body whose length isn't declared and whose end isn't sent.
fn start_body(stream: &mut TcpStream, allow: &str, length: usize) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 200 answer\r\ntransfer-encoding: chunked\r\n{allow}\r\n"
    )?;
    for chunk in vec![0; length].chunks(1000) {
        write!(stream, "{:x}\r\n", chunk.len())?;
        stream.write_all(chunk)?;
        stream.write_all(b"\r\n")?;
    }
    Ok(())
}

/// An answer that asks to wait for seven seconds, in a header that the page can read only if
/// it is `exposed`.
pub fn throttled(exposed: bool) -> Script {
    let expose = "access-control-expose-headers: retry-after\r\n";
    let expose = if exposed { expose } else { "" };
    Script::Status(429, format!("retry-after: 7\r\n{expose}"))
}
