//! A loopback DuckDuckGo Email Protection that answers the two calls the connector makes as the
//! service answers them, with knobs for errors, rate limits and hostile answers.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use serde_json::{Value, json};

pub const TOKEN: &str = "duck-test-token-0123456789abcdef";

const WORDS: [&str; 8] = [
    "quiet", "otter", "lamp", "river", "maple", "pebble", "copper", "lantern",
];

#[derive(Clone)]
pub struct Canned {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Canned {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub uri: String,
    pub auth: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Default)]
struct State {
    made: Vec<String>,
    canned: VecDeque<Canned>,
    seen: Vec<Seen>,
}

#[derive(Clone)]
pub struct Mock {
    state: Arc<Mutex<State>>,
    pub url: String,
}

type Reply = (u16, Vec<(String, String)>, String);

fn reply(status: u16, body: Value) -> Reply {
    (status, Vec::new(), body.to_string())
}

impl State {
    fn handle(&mut self, method: &str, path: &str) -> Reply {
        match (method, path) {
            ("POST", "/api/email/addresses") => {
                let n = self.made.len();
                let local = format!(
                    "{}-{}-{}{n}",
                    WORDS[n % 8],
                    WORDS[(n / 8 + 3) % 8],
                    WORDS[(n + 5) % 8]
                );
                self.made.push(local.clone());
                reply(201, json!({"address": local}))
            }
            ("GET", "/api/email/dashboard") => reply(
                200,
                json!({
                    "invites": [],
                    "stats": {"addresses_generated": self.made.len()},
                    "user": {"cohort": "q1", "username": "gardener", "email": "me@example.com"},
                }),
            ),
            _ => reply(404, json!({"error": "not_found"})),
        }
    }
}

impl Mock {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let s = state.clone();
        let app = axum::Router::new().fallback(move |req: Request<Body>| {
            let s = s.clone();
            async move { serve(s, req).await }
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self { state, url }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn push(&self, canned: Canned) {
        self.state().canned.push_back(canned);
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state().seen.clone()
    }

    pub fn made(&self) -> usize {
        self.state().made.len()
    }
}

async fn serve(state: Arc<Mutex<State>>, req: Request<Body>) -> Response<Body> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let canned = {
        let mut s = state.lock().unwrap();
        s.seen.push(Seen {
            uri: format!("{path}?{query}"),
            auth: auth.clone(),
            body: body.to_vec(),
        });
        s.canned.pop_front()
    };
    let (status, headers, body) = if let Some(c) = canned {
        (c.status, c.headers, c.body)
    } else if auth.as_deref() != Some(&format!("Bearer {TOKEN}")) {
        reply(401, json!({"error": "unauthorized"}))
    } else {
        state.lock().unwrap().handle(&method, &path)
    };
    let mut r = Response::builder().status(StatusCode::from_u16(status).unwrap());
    for (k, v) in headers {
        r = r.header(k, v);
    }
    r.header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}
