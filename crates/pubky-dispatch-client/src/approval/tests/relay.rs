//! A retained relay inbox on loopback with scripted answers (Dispatch wire 3.10.1).

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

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
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = Arc::new(Self {
            origin: format!("http://{}", listener.local_addr().unwrap()),
            answer: Mutex::new(Answer::Retained),
            messages: Mutex::default(),
            log: Mutex::default(),
            held: Mutex::default(),
        });
        let serving = Arc::clone(&relay);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // A caller that gave up closes the connection.
                let _ = serving.serve(stream);
            }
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

    fn serve(&self, mut stream: TcpStream) -> io::Result<()> {
        let (method, path, body) = read_request(&stream)?;
        self.log
            .lock()
            .unwrap()
            .push((method.clone(), path.clone()));
        let answer = self.answer.lock().unwrap().clone();
        match answer {
            Answer::Retained => {
                let (status, found) = self.retain(&method, path, body);
                respond(&mut stream, status, "", &found)
            }
            Answer::Status(status, headers) => respond(&mut stream, status, &headers, &[]),
            Answer::Chunked { body, ended } => {
                stream.write_all(
                    b"HTTP/1.1 200 answer\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                )?;
                for chunk in body.chunks(1000) {
                    write!(stream, "{:x}\r\n", chunk.len())?;
                    stream.write_all(chunk)?;
                    stream.write_all(b"\r\n")?;
                }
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

fn read_request(stream: &TcpStream) -> io::Result<(String, String, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split(' ').map(str::to_owned);
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return Err(io::ErrorKind::InvalidData.into());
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
    Ok((method, path, body))
}

fn respond(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) -> io::Result<()> {
    let length = body.len();
    write!(
        stream,
        "HTTP/1.1 {status} answer\r\ncontent-length: {length}\r\n{headers}connection: close\r\n\r\n"
    )?;
    stream.write_all(body)
}
