//! A loopback addy.io that answers as app.addy.io/docs documents, with knobs for errors, rate
//! limits and hostile answers.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use serde_json::{Value, json};

pub const KEY: &str = "addy-test-key-0123456789";
pub const USERNAME_DOMAIN: &str = "johndoe.anonaddy.com";
pub const SHARED_DOMAIN: &str = "anonaddy.me";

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
    pub method: String,
    pub uri: String,
    pub auth: Option<String>,
    pub requested_with: Option<String>,
}

struct MockAlias {
    email: String,
    active: bool,
    description: Option<String>,
}

#[derive(Default)]
struct State {
    aliases: BTreeMap<String, MockAlias>,
    next: u64,
    limit: Option<u32>,
    subscription: Option<String>,
    page_size: usize,
    next_email: Option<String>,
    canned: VecDeque<Canned>,
    seen: Vec<Seen>,
}

#[derive(Clone)]
pub struct Mock {
    state: Arc<Mutex<State>>,
    pub url: String,
}

pub fn alias_json(id: &str, email: &str, active: bool, description: Option<&str>) -> Value {
    let (local, domain) = email.rsplit_once('@').unwrap();
    json!({
        "id": id, "user_id": "ca0a4e09-c266-4f6f-845c-958db5090f09",
        "aliasable_id": null, "aliasable_type": null,
        "local_part": local, "extension": null, "domain": domain, "email": email,
        "active": active, "pinned": false, "description": description, "from_name": null,
        "attached_recipients_only": false,
        "emails_forwarded": 0, "emails_blocked": 0, "emails_replied": 0, "emails_sent": 0,
        "recipients": [], "labels": [],
        "last_forwarded": null, "last_blocked": null, "last_replied": null, "last_sent": null,
        "created_at": "2019-10-01 09:00:00", "updated_at": "2019-10-01 09:00:00", "deleted_at": null,
    })
}

type Reply = (u16, Vec<(String, String)>, String);

fn reply(status: u16, body: Value) -> Reply {
    (status, Vec::new(), body.to_string())
}

fn empty(status: u16) -> Reply {
    (status, Vec::new(), String::new())
}

impl State {
    fn wrap(&self, id: &str) -> Value {
        let a = &self.aliases[id];
        json!({"data": alias_json(id, &a.email, a.active, a.description.as_deref())})
    }

    fn handle(&mut self, method: &str, path: &str, query: &str, body: &[u8]) -> Reply {
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let not_found = || reply(404, json!({"message": "Not Found."}));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("GET", ["api", "v1", "account-details"]) => reply(
                200,
                json!({"data": {
                    "id": "ca0a4e09-c266-4f6f-845c-958db5090f09", "username": "johndoe",
                    "default_alias_domain": SHARED_DOMAIN, "default_alias_format": "custom",
                    "subscription": self.subscription,
                    "active_shared_domain_alias_count": self.aliases.len(),
                    "active_shared_domain_alias_limit": self.limit.unwrap_or(0),
                    "bandwidth": 0, "bandwidth_limit": 0,
                }}),
            ),
            ("GET", ["api", "v1", "aliases"]) => {
                let param = |k: &str| {
                    query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix(k))
                        .and_then(|v| v.parse::<usize>().ok())
                };
                let number = param("page%5Bnumber%5D=").unwrap_or(1).max(1);
                let size = param("page%5Bsize%5D=")
                    .unwrap_or(100)
                    .clamp(1, 100)
                    .min(self.page_size);
                let total = self.aliases.len();
                let last = total.div_ceil(size).max(1);
                let ids: Vec<String> = self
                    .aliases
                    .keys()
                    .skip((number - 1) * size)
                    .take(size)
                    .cloned()
                    .collect();
                let data: Vec<Value> = ids.iter().map(|id| self.wrap(id)["data"].clone()).collect();
                reply(
                    200,
                    json!({
                        "data": data,
                        "links": {"first": null, "last": null, "prev": null, "next": null},
                        "meta": {"current_page": number, "from": 1, "last_page": last, "path": "", "per_page": size, "to": 1, "total": total},
                    }),
                )
            }
            ("POST", ["api", "v1", "aliases"]) => {
                if self.limit.is_some_and(|l| self.aliases.len() as u32 >= l) {
                    return reply(
                        429,
                        json!({"message": "You have reached your limit for new aliases"}),
                    );
                }
                let domain = body
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if domain.is_empty() {
                    return reply(
                        422,
                        json!({"message": "The domain field is required.", "errors": {"domain": ["required"]}}),
                    );
                }
                self.next += 1;
                let n = self.next;
                let email = match self.next_email.take() {
                    Some(e) => e,
                    None => match body.get("format").and_then(Value::as_str) {
                        Some("custom") => {
                            let local = body
                                .get("local_part")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            if domain == SHARED_DOMAIN {
                                format!("{local}.x7k2q@{domain}")
                            } else {
                                format!("{local}@{domain}")
                            }
                        }
                        _ => format!("r{n:06}k@{domain}"),
                    },
                };
                if self.aliases.values().any(|a| a.email == email) {
                    return reply(
                        422,
                        json!({
                            "message": "The local part has already been taken.",
                            "errors": {"local_part": ["The local part has already been taken."]},
                        }),
                    );
                }
                let id = format!("50c9e585-e7f5-41c4-9016-{n:012}");
                let description = body
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.aliases.insert(
                    id.clone(),
                    MockAlias {
                        email,
                        active: true,
                        description,
                    },
                );
                reply(201, self.wrap(&id))
            }
            ("GET", ["api", "v1", "aliases", id]) => {
                if self.aliases.contains_key(*id) {
                    reply(200, self.wrap(id))
                } else {
                    not_found()
                }
            }
            ("DELETE", ["api", "v1", "aliases", id]) => {
                if self.aliases.remove(*id).is_some() {
                    empty(204)
                } else {
                    not_found()
                }
            }
            ("POST", ["api", "v1", "active-aliases"]) => {
                let id = body
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                match self.aliases.get_mut(&id) {
                    Some(a) => {
                        a.active = true;
                        reply(200, self.wrap(&id))
                    }
                    None => not_found(),
                }
            }
            ("DELETE", ["api", "v1", "active-aliases", id]) => match self.aliases.get_mut(*id) {
                Some(a) => {
                    a.active = false;
                    empty(204)
                }
                None => not_found(),
            },
            _ => not_found(),
        }
    }
}

impl Mock {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(State {
            page_size: 100,
            subscription: Some("pro".into()),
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

    pub fn set_limit(&self, limit: Option<u32>) {
        self.state().limit = limit;
    }

    pub fn set_subscription(&self, s: Option<&str>) {
        self.state().subscription = s.map(str::to_owned);
    }

    pub fn set_page_size(&self, n: usize) {
        self.state().page_size = n;
    }

    pub fn create_next_as(&self, email: &str) {
        self.state().next_email = Some(email.into());
    }

    pub fn push(&self, canned: Canned) {
        self.state().canned.push_back(canned);
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state().seen.clone()
    }

    pub fn emails(&self) -> Vec<String> {
        self.state()
            .aliases
            .values()
            .map(|a| a.email.clone())
            .collect()
    }

    pub fn active(&self, id: &str) -> Option<bool> {
        self.state().aliases.get(id).map(|a| a.active)
    }
}

async fn serve(state: Arc<Mutex<State>>, req: Request<Body>) -> Response<Body> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    let (auth, requested_with) = {
        let header = |k: &str| {
            req.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        (header("authorization"), header("x-requested-with"))
    };
    let body = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let canned = {
        let mut s = state.lock().unwrap();
        s.seen.push(Seen {
            method: method.clone(),
            uri: format!("{path}?{query}"),
            auth: auth.clone(),
            requested_with,
        });
        let pos = s
            .canned
            .iter()
            .position(|c| c.path.as_deref().is_none_or(|p| p == path));
        pos.and_then(|p| s.canned.remove(p))
    };
    let (status, headers, body) = if let Some(c) = canned {
        (c.status, c.headers, c.body)
    } else if auth.as_deref() != Some(&format!("Bearer {KEY}")) {
        reply(401, json!({"message": "Unauthenticated."}))
    } else {
        state.lock().unwrap().handle(&method, &path, &query, &body)
    };
    let mut r = Response::builder().status(StatusCode::from_u16(status).unwrap());
    for (k, v) in headers {
        r = r.header(k, v);
    }
    r.header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap()
}
