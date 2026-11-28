//! A loopback SimpleLogin that answers as `docs/api.md` documents, with knobs for errors,
//! rate limits and hostile answers.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, Response, StatusCode};
use serde_json::{Value, json};

pub const KEY: &str = "sl-test-key-0123456789";
pub const CUSTOM_DOMAIN: &str = "custom.example";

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
}

struct MockAlias {
    email: String,
    enabled: bool,
    note: Option<String>,
}

#[derive(Default)]
struct State {
    aliases: BTreeMap<u64, MockAlias>,
    contacts: BTreeMap<(u64, String), String>,
    next: u64,
    limit: Option<u32>,
    contacts_forbidden: bool,
    canned: VecDeque<Canned>,
    seen: Vec<Seen>,
    hang: bool,
    page_size: Option<usize>,
    next_email: Option<String>,
    contact_reverses: bool,
}

#[derive(Clone)]
pub struct Mock {
    state: Arc<Mutex<State>>,
    pub url: String,
}

fn alias_json(id: u64, a: &MockAlias) -> Value {
    json!({
        "id": id,
        "email": a.email,
        "name": null,
        "enabled": a.enabled,
        "creation_timestamp": 1_700_000_000u64 + id,
        "creation_date": "2023-11-14 22:13:20+00:00",
        "note": a.note,
        "nb_block": 0, "nb_forward": 0, "nb_reply": 0,
        "support_pgp": false, "disable_pgp": false,
        "mailbox": {"id": 1, "email": "me@example.com"},
        "mailboxes": [{"id": 1, "email": "me@example.com"}],
        "latest_activity": null,
        "pinned": false,
    })
}

fn reply(status: u16, body: Value) -> (u16, Vec<(String, String)>, String) {
    (status, Vec::new(), body.to_string())
}

impl State {
    fn under_limit(&self) -> bool {
        self.limit.is_none_or(|l| (self.aliases.len() as u32) < l)
    }

    fn add(&mut self, email: String, note: Option<String>) -> u64 {
        self.next += 1;
        let id = self.next;
        self.aliases.insert(
            id,
            MockAlias {
                email,
                enabled: true,
                note,
            },
        );
        id
    }

    fn handle(
        &mut self,
        method: &str,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> (u16, Vec<(String, String)>, String) {
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let forbidden = || reply(403, json!({"error": "Forbidden"}));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("GET", ["api", "user_info"]) => reply(
                200,
                json!({
                    "name": "Test Person", "is_premium": self.limit.is_none(), "email": "me@example.com",
                    "in_trial": false, "trial_end_timestamp": null, "profile_picture_url": null,
                    "max_alias_free_plan": self.limit.unwrap_or(10),
                }),
            ),
            ("GET", ["api", "stats"]) => reply(
                200,
                json!({
                    "nb_alias": self.aliases.len(), "nb_block": 0, "nb_forward": 0, "nb_reply": 0,
                }),
            ),
            ("GET", ["api", "v5", "alias", "options"]) => reply(
                200,
                json!({
                    "can_create": self.under_limit(),
                    "prefix_suggestion": "",
                    "suffixes": [
                        {"suffix": ".cat42@simplelogin.com", "signed_suffix": ".cat42@simplelogin.com.X6_7OQ.sig", "is_custom": false, "is_premium": false},
                        {"suffix": format!("@{CUSTOM_DOMAIN}"), "signed_suffix": format!("@{CUSTOM_DOMAIN}.Y7_8PR.sig"), "is_custom": true, "is_premium": false},
                    ],
                }),
            ),
            ("GET", ["api", "v2", "mailboxes"]) => reply(
                200,
                json!({
                    "mailboxes": [
                        {"id": 2, "email": "other@example.com", "default": false, "creation_timestamp": 1, "nb_alias": 0, "verified": true},
                        {"id": 1, "email": "me@example.com", "default": true, "creation_timestamp": 1, "nb_alias": 0, "verified": true},
                    ],
                }),
            ),
            ("POST", ["api", "alias", "random", "new"]) => {
                if !self.under_limit() {
                    return reply(
                        400,
                        json!({"error": "You have reached the limitation of a free account"}),
                    );
                }
                let n = self.next + 1;
                let note = body.get("note").and_then(Value::as_str).map(str::to_owned);
                let email = self
                    .next_email
                    .take()
                    .unwrap_or_else(|| format!("happy_word{n}@simplelogin.com"));
                let id = self.add(email, note);
                reply(201, alias_json(id, &self.aliases[&id]))
            }
            ("POST", ["api", "v3", "alias", "custom", "new"]) => {
                let prefix = body
                    .get("alias_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let signed = body
                    .get("signed_suffix")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let boxes = body
                    .get("mailbox_ids")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let suffix = if signed == format!("@{CUSTOM_DOMAIN}.Y7_8PR.sig") {
                    format!("@{CUSTOM_DOMAIN}")
                } else if signed == ".cat42@simplelogin.com.X6_7OQ.sig" {
                    ".cat42@simplelogin.com".to_owned()
                } else {
                    return reply(400, json!({"error": "Invalid signed suffix"}));
                };
                if prefix.is_empty() || boxes == 0 {
                    return reply(
                        400,
                        json!({"error": "request body does not follow the required format"}),
                    );
                }
                let email = format!("{prefix}{suffix}");
                if self.aliases.values().any(|a| a.email == email) {
                    return reply(409, json!({"error": format!("{email} already exists")}));
                }
                if !self.under_limit() {
                    return reply(
                        400,
                        json!({"error": "You have reached the limitation of a free account"}),
                    );
                }
                let note = body.get("note").and_then(Value::as_str).map(str::to_owned);
                let email = self.next_email.take().unwrap_or(email);
                let id = self.add(email, note);
                reply(201, alias_json(id, &self.aliases[&id]))
            }
            ("GET", ["api", "v2", "aliases"]) => {
                let page: usize = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("page_id="))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(usize::MAX);
                if page == usize::MAX {
                    return reply(
                        400,
                        json!({"error": "page_id must be provided in request query"}),
                    );
                }
                let list: Vec<Value> = self
                    .aliases
                    .iter()
                    .rev()
                    .skip(page.saturating_mul(self.page_size.unwrap_or(20)))
                    .take(self.page_size.unwrap_or(20))
                    .map(|(id, a)| alias_json(*id, a))
                    .collect();
                reply(200, json!({"aliases": list}))
            }
            (m, ["api", "aliases", id, rest @ ..]) => {
                let Ok(id) = id.parse::<u64>() else {
                    return forbidden();
                };
                if !self.aliases.contains_key(&id) {
                    return forbidden();
                }
                match (m, rest) {
                    ("GET", []) => reply(200, alias_json(id, &self.aliases[&id])),
                    ("DELETE", []) => {
                        self.aliases.remove(&id);
                        reply(200, json!({"deleted": true}))
                    }
                    ("POST", ["toggle"]) => {
                        let a = self.aliases.get_mut(&id).unwrap();
                        a.enabled = !a.enabled;
                        reply(200, json!({"enabled": a.enabled}))
                    }
                    ("POST", ["contacts"]) => {
                        if self.contacts_forbidden {
                            return reply(
                                403,
                                json!({"error": "Please upgrade to create a reverse-alias"}),
                            );
                        }
                        let Some(contact) = body.get("contact").and_then(Value::as_str) else {
                            return reply(400, json!({"error": "Contact cannot be empty"}));
                        };
                        let key = (id, contact.to_owned());
                        let existed = self.contacts.contains_key(&key);
                        let n = self.contacts.len();
                        let named = self.contact_reverses;
                        let reverse = self
                            .contacts
                            .entry(key)
                            .or_insert_with(|| {
                                if named {
                                    format!(
                                        "{}_xyzwq{n}@simplelogin.co",
                                        contact.replace('@', "_at_")
                                    )
                                } else {
                                    format!("ra+r{id}x{n}@simplelogin.co")
                                }
                            })
                            .clone();
                        reply(
                            if existed { 200 } else { 201 },
                            json!({
                                "id": n, "contact": contact, "creation_date": "2023-11-14 22:13:20+00:00",
                                "creation_timestamp": 1_700_000_000u64, "last_email_sent_date": null,
                                "last_email_sent_timestamp": null,
                                "reverse_alias": format!("\"{contact}\" <{reverse}>"),
                                "reverse_alias_address": reverse, "existed": existed,
                            }),
                        )
                    }
                    _ => reply(404, json!({"error": "not found"})),
                }
            }
            _ => reply(404, json!({"error": "not found"})),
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

    pub fn set_limit(&self, limit: Option<u32>) {
        self.state().limit = limit;
    }

    pub fn set_page_size(&self, n: usize) {
        self.state().page_size = Some(n);
    }

    pub fn create_next_as(&self, email: &str) {
        self.state().next_email = Some(email.into());
    }

    pub fn name_contacts_in_reverses(&self) {
        self.state().contact_reverses = true;
    }

    pub fn forbid_contacts(&self) {
        self.state().contacts_forbidden = true;
    }

    pub fn push(&self, canned: Canned) {
        self.state().canned.push_back(canned);
    }

    pub fn hang(&self) {
        self.state().hang = true;
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state().seen.clone()
    }

    pub fn alias_count(&self) -> usize {
        self.state().aliases.len()
    }

    pub fn enabled(&self, id: u64) -> Option<bool> {
        self.state().aliases.get(&id).map(|a| a.enabled)
    }
}

async fn serve(state: Arc<Mutex<State>>, req: Request<Body>) -> Response<Body> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    let auth = req
        .headers()
        .get("authentication")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let (hang, canned) = {
        let mut s = state.lock().unwrap();
        s.seen.push(Seen {
            uri: format!("{path}?{query}"),
            auth: auth.clone(),
        });
        let pos = s
            .canned
            .iter()
            .position(|c| c.path.as_deref().is_none_or(|p| p == path));
        (s.hang, pos.and_then(|p| s.canned.remove(p)))
    };
    if hang {
        std::future::pending::<()>().await;
    }
    let (status, headers, body) = if let Some(c) = canned {
        (c.status, c.headers, c.body)
    } else if auth.as_deref() != Some(KEY) {
        reply(401, json!({"error": "Wrong api key"}))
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
