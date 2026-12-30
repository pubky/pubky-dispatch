//! The shared connection to the own Dispatch, against TLS servers on loopback.

use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use pubky_dispatch_core::enc::unb64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::server::TlsStream;

use super::first_send_tests::{CA, tls_server};
use super::own::UNUSED;
use super::*;

const BOTH: &[&[u8]] = &[b"h2", b"http/1.1"];
const HTTP_1: &[&[u8]] = &[b"http/1.1"];

/// A request as a server read it.
#[derive(Clone)]
struct Got {
    /// Which of the server's connections it came on, counted from 1.
    on: usize,
    http2: bool,
    method: String,
    target: String,
    mark: String,
    body: Vec<u8>,
}

#[derive(Default)]
struct Seen {
    connections: usize,
    got: Vec<Got>,
    resets: Vec<h2::Reason>,
}

/// The server's end of a connection. Once it is lost, what the server sends doesn't arrive any more,
/// and nothing closes it.
struct Line {
    socket: TcpStream,
    on: usize,
    /// The connections up to this one are lost.
    lost: Arc<AtomicUsize>,
}

impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        read: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, read)
    }
}

impl AsyncWrite for Line {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.on <= self.lost.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(bytes.len()));
        }
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Answers every request with `{}`, one for `/hold` only when told to.
struct Server {
    origin: String,
    seen: Arc<Mutex<Seen>>,
    answer: Arc<Notify>,
    lost: Arc<AtomicUsize>,
}

impl Server {
    async fn start(offers: &'static [&'static [u8]]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Self {
            origin: format!("https://localhost:{port}"),
            seen: Arc::default(),
            answer: Arc::default(),
            lost: Arc::default(),
        };
        let (seen, answer) = (Arc::clone(&server.seen), Arc::clone(&server.answer));
        let lost = Arc::clone(&server.lost);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
                let on = {
                    let mut seen = seen.lock().unwrap();
                    seen.connections += 1;
                    seen.connections
                };
                let lost = Arc::clone(&lost);
                let line = Line { socket, on, lost };
                tokio::spawn(async move {
                    let Ok(tls) = tls_server(offers).accept(line).await else {
                        return;
                    };
                    if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
                        serve_2(tls, on, seen, answer).await;
                    } else {
                        serve_1(tls, on, seen, answer).await;
                    }
                });
            }
        });
        server
    }

    fn request(&self, target: &str, timeout: TimeoutClass) -> Request {
        Request {
            method: "POST".into(),
            origin: self.origin.clone(),
            path_and_query: target.into(),
            headers: vec![Header::new("dispatch-signature", "exact")],
            body: b"signed bytes".to_vec(),
            timeout,
        }
    }

    async fn until(&self, seen: impl Fn(&Seen) -> bool) {
        let wait = async {
            while !seen(&self.seen.lock().unwrap()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .expect("the server sees it");
    }

    /// Waits until `count` requests arrived.
    async fn got(&self, count: usize) {
        self.until(|seen| seen.got.len() >= count).await;
    }

    fn connections(&self) -> usize {
        self.seen.lock().unwrap().connections
    }

    /// Every connection there is now dies without a word. New ones work.
    fn lose_connections(&self) {
        self.lost.store(self.connections(), Ordering::SeqCst);
    }

    /// The target of each request, and the connection it came on.
    fn targets(&self) -> Vec<(String, usize)> {
        let seen = self.seen.lock().unwrap();
        seen.got
            .iter()
            .map(|got| (got.target.clone(), got.on))
            .collect()
    }
}

async fn serve_2(tls: TlsStream<Line>, on: usize, seen: Arc<Mutex<Seen>>, answer: Arc<Notify>) {
    // Requests at once each open a connection where there is none yet, and only one of them stays.
    let Ok(mut connection) = h2::server::handshake(tls).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let (head, mut incoming) = request.into_parts();
        let mut got = Got {
            on,
            http2: true,
            method: head.method.to_string(),
            target: head.uri.path_and_query().unwrap().to_string(),
            mark: head.headers["dispatch-signature"]
                .to_str()
                .unwrap()
                .to_owned(),
            body: Vec::new(),
        };
        let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
        tokio::spawn(async move {
            let target = got.target.clone();
            if target == "/hold" {
                seen.lock().unwrap().got.push(got);
                tokio::select! {
                    () = answer.notified() => {}
                    reason = std::future::poll_fn(|cx| respond.poll_reset(cx)) => {
                        seen.lock().unwrap().resets.push(reason.unwrap());
                        return;
                    }
                }
            } else if target != "/unread" {
                while let Some(part) = incoming.data().await {
                    let part = part.unwrap();
                    incoming
                        .flow_control()
                        .release_capacity(part.len())
                        .unwrap();
                    got.body.extend_from_slice(&part);
                }
                seen.lock().unwrap().got.push(got);
            }
            let mut head = hyper::Response::builder();
            let mut body = b"{}".to_vec();
            match target.as_str() {
                "/unread" => head = head.status(413),
                "/large" => body = vec![b'x'; 129],
                "/large?announced" => {
                    body = vec![b'x'; 129];
                    head = head.header("content-length", 129);
                }
                "/twice" => {
                    head = head
                        .header("dispatch-head", "a")
                        .header("dispatch-head", "a");
                }
                _ => {}
            }
            let head = head.body(()).unwrap();
            let mut stream = respond.send_response(head, false).unwrap();
            // Where the body wasn't read, the stream is then reset without an error.
            stream.send_data(body.into(), true).unwrap();
        });
    }
}

async fn serve_1(mut tls: TlsStream<Line>, on: usize, seen: Arc<Mutex<Seen>>, answer: Arc<Notify>) {
    let mut bytes = Vec::new();
    loop {
        // Every request here has the same body.
        while !bytes.ends_with(b"\r\n\r\nsigned bytes") {
            let mut read = [0; 1024];
            match tls.read(&mut read).await {
                Ok(count) if count > 0 => bytes.extend_from_slice(&read[..count]),
                _ => return,
            }
        }
        let text = String::from_utf8(std::mem::take(&mut bytes)).unwrap();
        let mut line = text.split(' ');
        let (method, target) = (line.next().unwrap(), line.next().unwrap());
        seen.lock().unwrap().got.push(Got {
            on,
            http2: false,
            method: method.into(),
            target: target.into(),
            mark: String::new(),
            body: Vec::new(),
        });
        if target == "/hold" {
            answer.notified().await;
        }
        let sent = tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
        if sent.await.is_err() {
            return;
        }
    }
}

/// A transport that trusts the servers here.
fn transport(config: HttpConfig) -> HttpTransport {
    fn trusts(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        let ca = reqwest::Certificate::from_der(&unb64(CA).unwrap()).unwrap();
        builder
            .add_root_certificate(ca)
            .resolve("localhost", ([127, 0, 0, 1], 0).into())
    }
    let mut http =
        HttpTransport::without_address_checks_for_loopback_tests(config.clone()).unwrap();
    http.peers = built(trusts(peers_builder(&config))).unwrap();
    http.own = Own::new(move || trusts(builder(&config))).unwrap();
    http
}

const POLL: TimeoutClass = TimeoutClass::LongPoll { wait_s: 25 };

/// How many connections five requests at once need, one of them the long poll, after a first one.
async fn connections_of_six(offers: &'static [&'static [u8]]) -> usize {
    let server = Server::start(offers).await;
    let http = transport(HttpConfig::default());
    let ask = |target, class| http.send(server.request(target, class));
    ask("/now", TimeoutClass::Bulk).await.unwrap();
    let beside = async {
        server.got(2).await;
        let four = [(); 4].map(|()| ask("/now", TimeoutClass::Bulk));
        for answer in futures_util::future::join_all(four).await {
            assert_eq!(answer.unwrap().body, b"{}");
        }
        server.answer.notify_waiters();
    };
    let (poll, ()) = tokio::join!(ask("/hold", POLL), beside);
    assert_eq!(poll.unwrap().status, 200);
    server.connections()
}

#[tokio::test]
async fn test_http_own_requests_share_one_connection() {
    assert_eq!(connections_of_six(BOTH).await, 1);
}

#[tokio::test]
async fn test_http_own_requests_use_http_1_where_the_server_offers_nothing_else() {
    for offers in [HTTP_1, &[]] {
        assert_eq!(connections_of_six(offers).await, 5);
    }
}

#[tokio::test]
async fn test_http_others_are_asked_over_http_1() {
    let server = Server::start(BOTH).await;
    let http = transport(HttpConfig::default());
    let ask = || server.request("/now", TimeoutClass::Bulk);
    http.send(ask()).await.unwrap();
    http.send_to_another(ask()).await.unwrap();
    let seen = server.seen.lock().unwrap();
    let http2: Vec<_> = seen.got.iter().map(|got| got.http2).collect();
    assert_eq!(http2, [true, false]);
}

/// The request arrives as it was signed, also with a body the first window doesn't hold (Dispatch
/// wire 7.1).
#[tokio::test]
async fn test_http_2_carries_the_exact_request() {
    let server = Server::start(BOTH).await;
    let http = transport(HttpConfig::default());
    for (at, (method, target, bytes)) in [
        ("POST", "/v1/x/inbox?z=%2f&a=one+two&z=%2F&empty=", 65_536),
        ("POST", "/v1/x/ops?", 1 << 20),
        ("PUT", "/v1/x/ops/%2f/%C3%A9?x=%23", 1),
        ("GET", "/v1/x/identity", 0),
    ]
    .into_iter()
    .enumerate()
    {
        let request = Request {
            method: method.into(),
            body: (0..=u8::MAX).cycle().take(bytes).collect(),
            ..server.request(target, TimeoutClass::Bulk)
        };
        assert_eq!(http.send(request.clone()).await.unwrap().body, b"{}");
        let got = server.seen.lock().unwrap().got[at].clone();
        assert!(got.http2);
        assert_eq!((got.method.as_str(), got.target.as_str()), (method, target));
        assert_eq!(got.mark, "exact");
        assert!(got.body == request.body, "{target}");
    }
}

/// The rules for an answer are those of HTTP/1.1, and an answer that breaks one doesn't cost the
/// others their connection.
#[tokio::test]
async fn test_http_2_answers_keep_the_rules() {
    let server = Server::start(BOTH).await;
    let http = transport(HttpConfig {
        max_response_bytes: 128,
        ..HttpConfig::default()
    });
    for (target, refused) in [
        ("/large", TransportError::TooLarge(128)),
        ("/large?announced", TransportError::TooLarge(128)),
        (
            "/twice",
            TransportError::UnreadableSignedHeader { status: 200 },
        ),
    ] {
        let answer = http.send(server.request(target, TimeoutClass::Bulk)).await;
        assert_eq!(answer, Err(refused), "{target}");
    }
    // An answer given before the body was read arrives (Dispatch wire 7.6).
    let unread = Request {
        body: vec![b'x'; 1 << 20],
        ..server.request("/unread", TimeoutClass::Bulk)
    };
    assert_eq!(http.send(unread).await.unwrap().status, 413);
    let now = server.request("/now", TimeoutClass::Bulk);
    assert_eq!(http.send(now).await.unwrap().status, 200);
    assert_eq!(server.connections(), 1);
}

#[tokio::test]
async fn test_http_2_request_given_up_ends_its_stream_alone() {
    let server = Server::start(BOTH).await;
    let http = transport(HttpConfig::default());
    for body in [0, 1 << 20] {
        let held = Request {
            body: vec![b'x'; body],
            ..server.request("/hold", POLL)
        };
        let arrived = server.seen.lock().unwrap().got.len() + 1;
        tokio::select! {
            ended = http.send(held) => panic!("{ended:?}"),
            () = server.got(arrived) => {}
        }
        let now = server.request("/now", TimeoutClass::Bulk);
        assert_eq!(http.send(now).await.unwrap().status, 200);
    }
    let both = [h2::Reason::CANCEL; 2];
    server.until(|seen| seen.resets == both).await;
    assert_eq!(server.connections(), 1);
}

/// A connection may have died without a word. What still waits on it isn't given up for that.
#[tokio::test]
async fn test_http_own_request_at_its_limit_leaves_the_connection() {
    let server = Server::start(BOTH).await;
    let http = transport(HttpConfig {
        request_timeout_ms: 300,
        ..HttpConfig::default()
    });
    let ask = |target, class| http.send(server.request(target, class));
    ask("/now", TimeoutClass::Bulk).await.unwrap();
    let beside = async {
        server.got(2).await;
        let limit = ask("/hold", TimeoutClass::Ordinary).await;
        assert_eq!(limit, Err(TransportError::Timeout));
        ask("/now", TimeoutClass::Bulk).await.unwrap();
        ask("/now", TimeoutClass::Bulk).await.unwrap();
        server.answer.notify_waiters();
    };
    let (poll, ()) = tokio::join!(ask("/hold", POLL), beside);
    assert_eq!(poll.unwrap().status, 200);
    let targets = [
        ("/now", 1),
        ("/hold", 1),
        ("/hold", 1),
        ("/now", 2),
        ("/now", 2),
    ];
    assert_eq!(server.targets(), targets.map(|(to, on)| (to.into(), on)));
}

/// A connection that died while no request used it costs one request its limit.
#[tokio::test]
async fn test_http_own_connection_lost_while_unused_holds_one_request() {
    for offers in [HTTP_1, BOTH] {
        let server = Server::start(offers).await;
        let http = transport(HttpConfig {
            request_timeout_ms: 300,
            ..HttpConfig::default()
        });
        let ask = |class| http.send(server.request("/now", class));
        ask(TimeoutClass::Bulk).await.unwrap();
        server.lose_connections();
        let limit = ask(TimeoutClass::Ordinary).await;
        assert_eq!(limit, Err(TransportError::Timeout));
        ask(TimeoutClass::Ordinary).await.unwrap();
        ask(TimeoutClass::Ordinary).await.unwrap();
        assert_eq!(server.connections(), 2);
    }
}

/// The device slept for as long as the clock that goes on meanwhile counted beyond the one that
/// stands still, since a request last began. A connection from before a sleep that is longer than an
/// unused one is kept is left; time awake doesn't count.
#[tokio::test]
async fn test_http_own_connection_from_before_a_sleep_is_left() {
    for offers in [HTTP_1, BOTH] {
        let server = Server::start(offers).await;
        let http = transport(HttpConfig {
            request_timeout_ms: 300,
            ..HttpConfig::default()
        });
        let ask = |path| http.send(server.request(path, TimeoutClass::Ordinary));
        // Only the clock that goes on while the device sleeps moves.
        let sleep = |time| http.own.began().1 -= time;
        ask("/now").await.unwrap();
        sleep(UNUSED - Duration::from_secs(5));
        ask("/now").await.unwrap();
        // Awake for longer than that, as beside a long poll: both clocks move. The one that stands
        // still may count from the machine's start, so not on one that is up for less.
        let awake = UNUSED + Duration::from_secs(1);
        let since = http.own.began().0.checked_sub(awake);
        if let Some(since) = since {
            http.own.began().0 = since;
            sleep(awake);
        }
        ask("/now").await.unwrap();
        assert_eq!(server.connections(), 1);
        // An answer on its way since before the sleep doesn't hide it.
        let wake = async {
            server.got(4).await;
            sleep(UNUSED + Duration::from_secs(1));
            server.answer.notify_waiters();
        };
        let (held, ()) = tokio::join!(ask("/hold"), wake);
        held.unwrap();
        server.lose_connections();
        ask("/now").await.unwrap();
        ask("/now").await.unwrap();
        assert_eq!(server.connections(), 2);
        // Requests that begin together after a sleep share what is new.
        sleep(UNUSED + Duration::from_secs(1));
        let before = http.own.now();
        let [one, two] = [(); 2].map(|()| http.own.ask(TimeoutClass::Bulk).client.clone());
        assert!(Arc::ptr_eq(&one, &two) && !Arc::ptr_eq(&one, &before));
    }
}

/// Without that, an app that gives up each request before its limit stays on a dead connection.
#[tokio::test]
async fn test_http_own_request_given_up_late_leaves_the_connection() {
    let given_up = |class, after_ms, connections| async move {
        let server = Server::start(BOTH).await;
        let http = transport(HttpConfig::default());
        let held = http.send(server.request("/hold", class));
        let after = Duration::from_millis(after_ms);
        assert!(tokio::time::timeout(after, held).await.is_err());
        let now = server.request("/now", TimeoutClass::Bulk);
        http.send(now).await.unwrap();
        let what = format!("{class:?} after {after:?}");
        assert_eq!(server.connections(), connections, "{what}");
    };
    tokio::join!(
        given_up(TimeoutClass::Bulk, TURN_MS / 2, 1),
        given_up(TimeoutClass::Bulk, TURN_MS + 100, 2),
        // The service may hold this one for longer.
        given_up(POLL, TURN_MS + 100, 1),
    );
}

/// An app that moves asks two services through one transport, and the first may speak HTTP/1.1.
#[tokio::test]
async fn test_http_own_connection_without_an_answer_is_left_after_another_server_answered() {
    let (old, new) = (Server::start(HTTP_1).await, Server::start(BOTH).await);
    let http = transport(HttpConfig {
        request_timeout_ms: 300,
        ..HttpConfig::default()
    });
    let now = |server: &Server| http.send(server.request("/now", TimeoutClass::Bulk));
    now(&old).await.unwrap();
    let limit = http
        .send(new.request("/hold", TimeoutClass::Ordinary))
        .await;
    assert_eq!(limit, Err(TransportError::Timeout));
    now(&new).await.unwrap();
    let targets = [("/hold", 1), ("/now", 2)];
    assert_eq!(new.targets(), targets.map(|(to, on)| (to.into(), on)));
}

/// Over HTTP/1.1 a connection that no request uses may have died too.
#[tokio::test]
async fn test_http_1_request_at_its_limit_leaves_the_unused_connections() {
    let server = Server::start(HTTP_1).await;
    let http = transport(HttpConfig {
        request_timeout_ms: 300,
        ..HttpConfig::default()
    });
    let ask = |target, class| http.send(server.request(target, class));
    let answer = |count| {
        let server = &server;
        async move {
            server.got(count).await;
            server.answer.notify_waiters();
        }
    };
    let hold = || ask("/hold", TimeoutClass::Bulk);
    let (one, two, three, ()) = tokio::join!(hold(), hold(), hold(), answer(3));
    assert!(one.is_ok() && two.is_ok() && three.is_ok());
    assert_eq!(server.connections(), 3);
    let beside = async {
        server.got(4).await;
        let limit = ask("/hold", TimeoutClass::Ordinary).await;
        assert_eq!(limit, Err(TransportError::Timeout));
        ask("/now", TimeoutClass::Bulk).await.unwrap();
        answer(6).await;
    };
    let (poll, ()) = tokio::join!(ask("/hold", POLL), beside);
    assert_eq!(poll.unwrap().status, 200);
    assert_eq!(server.connections(), 4);
}

const REFUSED_STREAM: &[u8] = &[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];
const GOAWAY_BEFORE_IT: &[u8] = &[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// `:status: 204` with the end of the stream.
const ANSWERED: &[u8] = &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89];

/// Sends one request, a `POST` with a body or another `method` without one, to a server that reads
/// it on one connection after another, ends each with the next of `frames` after `pause`, and is
/// gone. Returns the answer and how often the server read the request.
async fn ended_with(
    method: &str,
    frames: &[&[u8]],
    pause: Duration,
    limit_ms: u64,
) -> (Result<Response, TransportError>, usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sent = if method == "POST" {
        b"signed bytes".to_vec()
    } else {
        Vec::new()
    };
    let request = Request {
        method: method.into(),
        origin: format!("https://localhost:{port}"),
        path_and_query: "/v1/x/ops".into(),
        headers: Vec::new(),
        body: sent.clone(),
        timeout: TimeoutClass::Ordinary,
    };
    let mut listener = Some(listener);
    let reads = std::cell::Cell::new(0);
    let serve = async {
        for (at, with) in frames.iter().enumerate() {
            let (socket, _) = listener.as_ref().unwrap().accept().await.unwrap();
            let mut tls = tls_server(BOTH).accept(socket).await.unwrap();
            // The client's preface, then its frames: nine bytes with the length first, the type
            // fourth and the flags fifth, and the payload. Type 0 is the body, 1 the head, and the
            // last of them has flag 1.
            let mut read = vec![0; 24];
            let mut body = Vec::new();
            tls.read_exact(&mut read).await.unwrap();
            tls.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut frame = [0; 9];
            loop {
                tls.read_exact(&mut frame).await.unwrap();
                let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]);
                read.resize(length as usize, 0);
                tls.read_exact(&mut read).await.unwrap();
                if frame[3] == 0 {
                    body.extend_from_slice(&read);
                }
                if frame[3] <= 1 && frame[4] & 1 == 1 {
                    break;
                }
            }
            assert_eq!(body, sent);
            reads.set(reads.get() + 1);
            if at + 1 == frames.len() {
                // Sent once more, the request would find no server.
                listener = None;
            }
            tokio::time::sleep(pause).await;
            tls.write_all(with).await.unwrap();
            let _ = tls.shutdown().await;
            let _ = tls.read(&mut frame).await;
        }
        std::future::pending().await
    };
    let http = transport(HttpConfig {
        request_timeout_ms: limit_ms,
        ..HttpConfig::default()
    });
    let answer = tokio::select! {
        answer = http.send(request) => answer,
        () = serve => unreachable!(),
    };
    (answer, reads.get())
}

/// A request whose stream the server refused is sent again with the same bytes, and so is a read
/// that met the server's end of the connection. At most twice, and within one limit.
#[tokio::test]
async fn test_http_2_request_the_server_did_not_read_is_sent_again() {
    for (method, frames) in [
        ("POST", [REFUSED_STREAM, ANSWERED].as_slice()),
        ("GET", &[GOAWAY_BEFORE_IT, GOAWAY_BEFORE_IT, ANSWERED]),
    ] {
        let (answer, reads) = ended_with(method, frames, Duration::ZERO, 10_000).await;
        assert_eq!(answer.unwrap().status, 204);
        assert_eq!(reads, frames.len());
    }
    let refused = [REFUSED_STREAM; 4];
    let (answer, reads) = ended_with("POST", &refused, Duration::ZERO, 10_000).await;
    assert!(
        matches!(answer, Err(TransportError::Other(_))),
        "{answer:?}"
    );
    assert_eq!(reads, 3);
    // The second answer comes within a limit of its own, but not within the one of both.
    let slow = Duration::from_secs(1);
    let (answer, reads) = ended_with("POST", &[REFUSED_STREAM, ANSWERED], slow, 1_500).await;
    assert!(matches!(answer, Err(TransportError::Timeout)), "{answer:?}");
    assert_eq!(reads, 2);
}

/// After any other end the server may have carried the request out, and a second one could apply
/// again. For a write that includes the end of the connection without an error, which hyper can
/// report for a request that was read, above all for one without a body: it arrives whole at once.
#[tokio::test]
async fn test_http_2_request_the_server_may_have_read_is_sent_once() {
    for (what, method, with) in [
        ("the connection ends", "POST", [].as_slice()),
        ("GOAWAY before a write", "DELETE", GOAWAY_BEFORE_IT),
        (
            "RST_STREAM with INTERNAL_ERROR",
            "POST",
            &[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 2],
        ),
    ] {
        let (answer, reads) = ended_with(method, &[with, ANSWERED], Duration::ZERO, 10_000).await;
        assert!(
            matches!(answer, Err(TransportError::Other(_))),
            "{what}: {answer:?}"
        );
        assert_eq!(reads, 1, "{what}");
    }
}

/// The server had the request, so neither of these may read as never sent when no second connection
/// can be made, whatever the server says it did with it. A batch would be signed anew then and could
/// apply twice (Dispatch wire 2.1).
#[tokio::test]
async fn test_http_2_request_the_server_read_is_never_reported_as_unsent() {
    for (method, with) in [("POST", REFUSED_STREAM), ("GET", GOAWAY_BEFORE_IT)] {
        let (answer, _) = ended_with(method, &[with], Duration::ZERO, 10_000).await;
        assert!(
            matches!(answer, Err(TransportError::Other(_))),
            "{answer:?}"
        );
    }
}
