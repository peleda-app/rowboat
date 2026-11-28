//! A loopback Firefox Relay that answers as relay.firefox.com/api/v1/docs documents, with knobs
//! for errors, rate limits and hostile answers.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use serde_json::{Value, json};

pub const KEY: &str = "0123456789abcdef0123456789abcdef01234567";
pub const SUBDOMAIN: &str = "gardener";
pub const CUSTOM_DOMAIN: &str = "gardener.mozmail.com";

#[derive(Clone)]
pub struct Canned {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub path: Option<String>,
}

impl Canned {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            path: None,
        }
    }

    pub fn on(mut self, path: &str) -> Self {
        self.path = Some(path.into());
        self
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
    pub body: String,
}

struct Mask {
    full: String,
    enabled: bool,
    description: String,
}

#[derive(Default)]
struct State {
    random: BTreeMap<u64, Mask>,
    custom: BTreeMap<u64, Mask>,
    deleted: Vec<String>,
    next: u64,
    premium: bool,
    subdomain: Option<String>,
    free_limit: u32,
    paused: bool,
    next_full: Option<String>,
    domain_list_forbidden: bool,
    canned: VecDeque<Canned>,
    seen: Vec<Seen>,
}

#[derive(Clone)]
pub struct Mock {
    state: Arc<Mutex<State>>,
    pub url: String,
}

pub fn mask_json(id: u64, full: &str, enabled: bool, description: &str, custom: bool) -> Value {
    let local = full.rsplit_once('@').map(|(l, _)| l).unwrap_or(full);
    let mut v = json!({
        "id": id, "address": local, "full_address": full, "enabled": enabled,
        "block_list_emails": false, "block_level_one_trackers": false,
        "description": description, "used_on": "",
        "created_at": "2023-06-01T12:30:00.123456Z", "last_modified_at": "2023-06-01T12:30:00.123456Z",
        "last_used_at": null, "num_forwarded": 0, "num_blocked": 0, "num_level_one_trackers_blocked": 0,
        "num_replied": 0, "num_spam": 0,
        "mask_type": if custom { "custom" } else { "random" },
    });
    if !custom {
        v["domain"] = 2.into();
        v["generated_for"] = "".into();
    }
    v
}

type Reply = (u16, Vec<(String, String)>, String);

fn reply(status: u16, body: Value) -> Reply {
    (status, Vec::new(), body.to_string())
}

fn empty(status: u16) -> Reply {
    (status, Vec::new(), String::new())
}

fn refusal(status: u16, code: &str) -> Reply {
    reply(status, json!({"detail": "Refused.", "error_code": code}))
}

impl State {
    fn list(&mut self, custom: bool) -> &mut BTreeMap<u64, Mask> {
        if custom {
            &mut self.custom
        } else {
            &mut self.random
        }
    }

    fn render(&mut self, custom: bool, id: u64) -> Value {
        let m = &self.list(custom)[&id];
        mask_json(id, &m.full, m.enabled, &m.description, custom)
    }

    fn handle(&mut self, method: &str, path: &str, body: &[u8]) -> Reply {
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let not_found = || reply(404, json!({"detail": "Not found."}));
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let collection = |c: &str| match c {
            "relayaddresses" => Some(false),
            "domainaddresses" => Some(true),
            _ => None,
        };
        match (method, parts.as_slice()) {
            ("GET", ["api", "v1", "profiles"]) => reply(
                200,
                json!([{
                    "id": 11, "server_storage": true, "store_phone_log": true,
                    "subdomain": self.subdomain.as_deref().filter(|_| self.premium),
                    "has_premium": self.premium, "has_phone": false, "has_vpn": false,
                    "onboarding_state": 3, "date_subscribed": null, "avatar": null,
                    "next_email_try": "2023-06-01T12:30:00Z", "bounce_status": [false, ""],
                    "api_token": KEY, "emails_blocked": 0, "emails_forwarded": 0, "emails_replied": 0,
                    "level_one_trackers_blocked": 0, "remove_level_one_email_trackers": false,
                    "total_masks": self.random.len() + self.custom.len(),
                    "at_mask_limit": !self.premium && self.random.len() as u32 >= self.free_limit,
                    "metrics_enabled": true,
                }]),
            ),
            ("GET", ["api", "v1", c]) if collection(c).is_some() => {
                let custom = collection(c).unwrap();
                if custom && self.domain_list_forbidden {
                    return refusal(403, "forbidden");
                }
                let ids: Vec<u64> = self.list(custom).keys().rev().copied().collect();
                let data: Vec<Value> = ids.into_iter().map(|id| self.render(custom, id)).collect();
                reply(200, Value::Array(data))
            }
            ("POST", ["api", "v1", c]) if collection(c).is_some() => {
                let custom = collection(c).unwrap();
                if self.paused {
                    return refusal(403, "account_is_paused");
                }
                if custom && !self.premium {
                    return refusal(403, "free_tier_no_subdomain_masks");
                }
                if !custom && !self.premium && self.random.len() as u32 >= self.free_limit {
                    return refusal(403, "free_tier_limit");
                }
                let description = body
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if description.chars().count() > 64 {
                    return reply(400, json!({"description": ["Too long."]}));
                }
                self.next += 1;
                let n = self.next;
                let full = match self.next_full.take() {
                    Some(f) => f,
                    None if custom => {
                        let local = body
                            .get("address")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        format!("{local}@{CUSTOM_DOMAIN}")
                    }
                    None => format!("m{n:08}@mozmail.com"),
                };
                if self.deleted.contains(&full) {
                    return refusal(400, "address_unavailable");
                }
                if self
                    .random
                    .values()
                    .chain(self.custom.values())
                    .any(|m| m.full == full)
                {
                    return refusal(409, "duplicate_address");
                }
                self.list(custom).insert(
                    n,
                    Mask {
                        full,
                        enabled: body.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                        description,
                    },
                );
                reply(201, self.render(custom, n))
            }
            (m, ["api", "v1", c, id]) if collection(c).is_some() => {
                let custom = collection(c).unwrap();
                let Ok(id) = id.parse::<u64>() else {
                    return not_found();
                };
                if !self.list(custom).contains_key(&id) {
                    return not_found();
                }
                match m {
                    "GET" => reply(200, self.render(custom, id)),
                    "PATCH" => {
                        if let Some(e) = body.get("enabled").and_then(Value::as_bool) {
                            self.list(custom).get_mut(&id).unwrap().enabled = e;
                        }
                        reply(200, self.render(custom, id))
                    }
                    "DELETE" => {
                        let m = self.list(custom).remove(&id).unwrap();
                        self.deleted.push(m.full);
                        empty(204)
                    }
                    _ => reply(405, json!({"detail": "Method not allowed."})),
                }
            }
            _ => not_found(),
        }
    }
}

impl Mock {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(State {
            premium: true,
            subdomain: Some(SUBDOMAIN.into()),
            free_limit: 5,
            ..State::default()
        }));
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

    pub fn set_premium(&self, premium: bool) {
        self.state().premium = premium;
    }

    pub fn set_subdomain(&self, subdomain: Option<&str>) {
        self.state().subdomain = subdomain.map(str::to_owned);
    }

    pub fn set_paused(&self, paused: bool) {
        self.state().paused = paused;
    }

    pub fn forbid_domain_list(&self) {
        self.state().domain_list_forbidden = true;
    }

    pub fn create_next_as(&self, full: &str) {
        self.state().next_full = Some(full.into());
    }

    pub fn push(&self, canned: Canned) {
        self.state().canned.push_back(canned);
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state().seen.clone()
    }

    pub fn addresses(&self) -> Vec<String> {
        let s = self.state();
        s.random
            .values()
            .chain(s.custom.values())
            .map(|m| m.full.clone())
            .collect()
    }

    pub fn enabled(&self, custom: bool, id: u64) -> Option<bool> {
        let s = self.state();
        let list = if custom { &s.custom } else { &s.random };
        list.get(&id).map(|m| m.enabled)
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
            body: String::from_utf8_lossy(&body).into_owned(),
        });
        let pos = s
            .canned
            .iter()
            .position(|c| c.path.as_deref().is_none_or(|p| p == path));
        pos.and_then(|p| s.canned.remove(p))
    };
    let (status, headers, body) = if let Some(c) = canned {
        (c.status, c.headers, c.body)
    } else if auth.as_deref() != Some(&format!("Token {KEY}")) {
        reply(401, json!({"detail": "Invalid token."}))
    } else {
        state.lock().unwrap().handle(&method, &path, &body)
    };
    let mut r = Response::builder().status(StatusCode::from_u16(status).unwrap());
    for (k, v) in headers {
        r = r.header(k, v);
    }
    r.header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}
