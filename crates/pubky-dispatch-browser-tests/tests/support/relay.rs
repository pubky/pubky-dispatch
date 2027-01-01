//! A Pubky Auth relay on loopback that keeps a message until it is deleted (Dispatch wire
//! 3.10.1), and lets pages of other origins use it.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use super::{Answer, Request, serve};

/// How long a read waits for a message before `408`.
const HOLD: Duration = Duration::from_millis(500);

#[derive(Default)]
pub struct Relay {
    messages: Mutex<HashMap<String, Vec<u8>>>,
    arrived: Condvar,
    /// The method and path of every request, in order.
    log: Mutex<Vec<(String, String)>>,
}

impl Relay {
    /// The relay and the URL of its inbox.
    pub fn start() -> (Arc<Self>, String) {
        let relay = Arc::new(Self::default());
        let serving = Arc::clone(&relay);
        let origin = serve(move |request| serving.answer(request));
        (relay, format!("{origin}/inbox/"))
    }

    /// The method and path of every request so far, in order.
    pub fn log(&self) -> Vec<(String, String)> {
        self.log.lock().unwrap().clone()
    }

    /// How many messages the relay still keeps.
    pub fn kept(&self) -> usize {
        self.messages.lock().unwrap().len()
    }

    fn answer(&self, request: Request) -> Answer {
        let Request {
            method,
            path,
            origin,
            body,
        } = request;
        self.log
            .lock()
            .unwrap()
            .push((method.clone(), path.clone()));
        let mut answer = match method.as_str() {
            "OPTIONS" => Answer {
                headers: "access-control-allow-methods: GET, DELETE\r\n".into(),
                ..Answer::new(200, "")
            },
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
        };
        if let Some(origin) = origin {
            answer.headers.push_str(&format!(
                "access-control-allow-origin: {origin}\r\n\
                 access-control-expose-headers: retry-after\r\n"
            ));
        }
        answer
    }
}
