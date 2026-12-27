//! What a restored app sends other people before its first read (Dispatch spec 12.4
//! "Certificate"): nothing under a certificate that may have been renewed since the backup.

use std::sync::Mutex;

use super::*;
use crate::app::{AppBackup, drive_peers};
use crate::transport::{BoxFuture, Request, Response};
use pubky_dispatch_core::http::header;

/// A Dispatch that notes the certificate each request presents.
struct Presented {
    inner: Arc<dyn Transport>,
    certs: Mutex<Vec<String>>,
}

impl Presented {
    /// In front of bob's Dispatch from now on.
    fn at_bobs(s: &Setup) -> Arc<Self> {
        let inner = s.peer.transport();
        let certs = Mutex::default();
        let presented = Arc::new(Self { inner, certs });
        s.router
            .add(PEER_ORIGIN, Arc::clone(&presented) as Arc<dyn Transport>);
        presented
    }

    /// Whether there were requests since the last call, and all of them presented `cert`.
    fn only(&self, cert: &AppCert) -> bool {
        let certs = std::mem::take(&mut *self.certs.lock().unwrap());
        !certs.is_empty() && certs.iter().all(|c| *c == cert.signed().compact())
    }

    fn nothing(&self) -> bool {
        self.certs.lock().unwrap().is_empty()
    }
}

impl Transport for Presented {
    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.inner.sleep(ms)
    }

    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let cert = request.header(header::CERT).unwrap_or_default().to_owned();
        self.certs.lock().unwrap().push(cert);
        self.inner.send(request)
    }
}

/// The calls that send.
#[derive(Clone, Copy, Debug)]
enum Sends {
    Message,
    Flush,
    FlushApart,
    AtOnce,
}

async fn drive(app: &mut App) {
    let app = &tokio::sync::Mutex::new(app);
    drive_peers(|turn| async move { turn.run(&mut **app.lock().await).await })
        .await
        .unwrap();
}

impl Sends {
    /// Queue a note to bob and send it by this call. Returns its `msg_id`.
    async fn note(self, s: &Setup, app: &mut App) -> String {
        if matches!(self, Self::Message) {
            return app.send(s.note("hello")).await.unwrap().0;
        }
        let msg_id = app.queue(s.note("hello")).await.unwrap();
        match self {
            Self::Message => unreachable!("sent above"),
            Self::Flush => drop(app.flush_outbox().await.unwrap()),
            Self::FlushApart => app.flush_outbox_apart().await.unwrap(),
            Self::AtOnce => app.flush_message_at_once(&msg_id).await.unwrap(),
        }
        drive(app).await;
        msg_id
    }
}

/// `msg_id` is saved and untried, and says what it waits for.
async fn waits(app: &App, msg_id: &str) {
    match app.delivery(msg_id).await.unwrap() {
        Some(Delivery::Queued {
            tries: 0,
            last_error: Some(why),
            ..
        }) => assert!(why.contains("after a restore"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// The wallet, which wrote to bob before, and its backup.
async fn backed_up(s: &Setup, permissions: &[Permission]) -> (App, AppBackup) {
    let mut app = s.join_with("wallet", permissions).await;
    let (_, delivery) = app.send(s.note("before the backup")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let backup = app.backup().await.unwrap();
    (app, backup)
}

/// The app took a renewal after its backup, and the earlier certificate counts no more. The
/// restored app holds that one, and doesn't present it to anyone: neither with a message nor
/// with the `identity.json` that it owes bob's Dispatch once it knows of the renewal. What the
/// user sends is saved and goes after the first read, under the renewed certificate.
#[tokio::test]
async fn test_restored_sends_wait_for_the_renewed_certificate() {
    for sends in [
        Sends::Message,
        Sends::Flush,
        Sends::FlushApart,
        Sends::AtOnce,
    ] {
        for knows_of_it in [false, true] {
            let case = format!("{sends:?}, {knows_of_it}");
            let s = Setup::new();
            let (mut app, backup) = backed_up(&s, &[Permission::ReplyAdd]).await;
            let old = app.cert().clone();
            s.w.clock.advance_ms(1_000);
            let now = s.w.clock.now_ms();
            let renewed = cert_for(&s.w.alice, &app_keys("wallet"), now, &["sample-a"]);
            let docs = s.sign_renewal(&old, &renewed, now);
            s.deliver_renewal(app.app_id(), &renewed, &docs);
            s.w.homeserver.publish(&docs.1).unwrap();
            app.receive_known(None).await.unwrap();
            assert_eq!(app.cert().hash(), renewed.hash());
            drop(app);

            let presented = Presented::at_bobs(&s);
            let mut restored = s.restore_fresh(&backup).await.unwrap();
            if knows_of_it {
                restored.refresh_identity().await.unwrap();
            }
            let msg_id = sends.note(&s, &mut restored).await;
            assert!(presented.nothing(), "{case}");
            waits(&restored, &msg_id).await;

            restored.receive_known(None).await.unwrap();
            assert_eq!(restored.cert().hash(), renewed.hash());
            restored.flush_outbox().await.unwrap();
            let delivery = restored.delivery(&msg_id).await.unwrap().unwrap();
            assert!(accepted(&delivery), "{case}: {delivery:?}");
            assert!(presented.only(&renewed), "{case}");
            assert_eq!(s.peer.received().last(), Some(&msg_id));
        }
    }
}

/// The own Dispatch gives no answer after the restore. Once the Homeserver showed that the
/// newest `identity.json` lists the certificate the app holds, its messages go all the same.
/// Before that they wait, and every call still returns.
#[tokio::test]
async fn test_restored_sends_need_no_answer_of_the_own_dispatch() {
    let s = Setup::new();
    let (app, backup) = backed_up(&s, &[]).await;
    let cert = app.cert().clone();
    drop(app);
    let mut restored = s.restore_fresh(&backup).await.unwrap();
    s.router.remove(ORIGIN);
    let presented = Presented::at_bobs(&s);
    let msg_id = Sends::Message.note(&s, &mut restored).await;
    assert!(restored.receive(None).await.is_err());
    s.w.homeserver.set_down(true);
    let read = restored.refresh_identity().await.unwrap();
    assert_eq!(read, IdentityRefresh::Unavailable);
    restored.flush_outbox().await.unwrap();
    waits(&restored, &msg_id).await;
    assert!(presented.nothing());

    s.w.homeserver.set_down(false);
    let read = restored.refresh_identity().await.unwrap();
    assert!(matches!(read, IdentityRefresh::Current { .. }), "{read:?}");
    restored.flush_outbox().await.unwrap();
    let delivery = restored.delivery(&msg_id).await.unwrap().unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert!(presented.only(&cert));
}
