//! A retained relay inbox on loopback with scripted answers (Dispatch wire 3.10.1).

#[allow(dead_code)] // The browser tests use the rest.
#[path = "../../../../../tests/support/loopback_http.rs"]
mod loopback_http;

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use loopback_http::{Request, listen, respond, serve, start_chunked};
use url::Url;

use crate::approval::Inbox;

/// How the relay answers every request until told otherwise.
#[derive(Clone)]
pub(super) enum Answer {
    /// Keeps messages until deleted: 408 for a missing one on GET, 404 on DELETE.
    Retained,
    /// This status with these header lines, each ending in CRLF.
    Status(u16, String),
    /// A chunked body without a declared length. If not `ended`, the connection stays open
    /// and the body never completes.
    Chunked { body: Vec<u8>, ended: bool },
    /// Reads the request and never answers.
    Silent,
}

pub(super) struct Relay {
    pub(super) origin: String,
    answer: Mutex<Answer>,
    messages: Mutex<HashMap<String, Vec<u8>>>,
    /// The method and path of every request, in order.
    log: Mutex<Vec<(String, String)>>,
    /// Connections kept open without a complete answer.
    held: Mutex<Vec<TcpStream>>,
}

impl Relay {
    pub(super) fn start() -> Arc<Self> {
        let (listener, origin) = listen();
        let relay = Arc::new(Self {
            origin,
            answer: Mutex::new(Answer::Retained),
            messages: Mutex::default(),
            log: Mutex::default(),
            held: Mutex::default(),
        });
        let serving = Arc::clone(&relay);
        serve(listener, move |request, stream| {
            serving.serve(request, stream)
        });
        relay
    }

    /// A newly built inbox on this relay.
    pub(super) fn inbox(&self, secret: [u8; 32]) -> Inbox {
        let url = Url::parse(&format!("{}/inbox", self.origin)).unwrap();
        Inbox::new(url, secret).unwrap()
    }

    pub(super) fn answer(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    /// The paths requested with `method` so far, in order.
    pub(super) fn paths(&self, method: &str) -> Vec<String> {
        let log = self.log.lock().unwrap();
        let sent = log.iter().filter(|(m, _)| m == method);
        sent.map(|(_, path)| path.clone()).collect()
    }

    /// How many messages the relay still keeps.
    pub(super) fn kept(&self) -> usize {
        self.messages.lock().unwrap().len()
    }

    fn serve(&self, request: Request, mut stream: TcpStream) -> io::Result<()> {
        let Request {
            method, path, body, ..
        } = request;
        self.log
            .lock()
            .unwrap()
            .push((method.clone(), path.clone()));
        let answer = self.answer.lock().unwrap().clone();
        match answer {
            Answer::Retained => {
                let (status, found) = self.retain(&method, path, body);
                respond(stream, &loopback_http::Answer::new(status, found))
            }
            Answer::Status(status, headers) => {
                let answer = loopback_http::Answer::new(status, "");
                respond(stream, &loopback_http::Answer { headers, ..answer })
            }
            Answer::Chunked { body, ended } => {
                start_chunked(&mut stream, "", &body)?;
                if ended {
                    return stream.write_all(b"0\r\n\r\n");
                }
                self.held.lock().unwrap().push(stream);
                Ok(())
            }
            Answer::Silent => {
                self.held.lock().unwrap().push(stream);
                Ok(())
            }
        }
    }

    fn retain(&self, method: &str, path: String, body: Vec<u8>) -> (u16, Vec<u8>) {
        let mut messages = self.messages.lock().unwrap();
        match method {
            "POST" => {
                messages.insert(path, body);
                (200, Vec::new())
            }
            "GET" => match messages.get(&path) {
                Some(body) => (200, body.clone()),
                None => (408, Vec::new()),
            },
            _ => match messages.remove(&path) {
                Some(_) => (200, Vec::new()),
                None => (404, Vec::new()),
            },
        }
    }
}
