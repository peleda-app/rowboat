//! A loopback HTTP/1.1 server for the push senders' tests: it records every request and answers
//! from a script, so APNs, FCM and UnifiedPush can be played without the network.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

/// One request the server received.
#[derive(Debug, Clone)]
pub struct Request {
    /// The method.
    pub method: Method,
    /// The path and query.
    pub path: String,
    /// The headers, names lowercase.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Bytes,
}

impl Request {
    /// The first value of header `name` (lowercase).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A scripted answer.
#[derive(Debug, Clone)]
pub struct Reply {
    /// For requests whose path starts with this; `None` matches every path.
    pub path: Option<String>,
    /// The status.
    pub status: u16,
    /// Extra headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: String,
}

impl Reply {
    /// A reply with `status` and `body` for any path.
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            path: None,
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// Adds a header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Only for paths starting with `prefix`.
    pub fn on(mut self, prefix: &str) -> Self {
        self.path = Some(prefix.into());
        self
    }
}

#[derive(Default)]
struct Shared {
    requests: Mutex<Vec<Request>>,
    script: Mutex<VecDeque<Reply>>,
    standing: Mutex<Vec<Reply>>,
}

/// The running server; stops when dropped.
pub struct MockServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle(
    State(shared): State<Arc<Shared>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_default();
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    shared.requests.lock().unwrap().push(Request {
        method,
        path: path.clone(),
        headers,
        body,
    });
    let matches = |r: &Reply| r.path.as_ref().is_none_or(|p| path.starts_with(p));
    let scripted = {
        let mut script = shared.script.lock().unwrap();
        let at = script.iter().position(matches);
        at.and_then(|i| script.remove(i))
    };
    let reply = scripted
        .or_else(|| {
            shared
                .standing
                .lock()
                .unwrap()
                .iter()
                .find(|r| matches(r))
                .cloned()
        })
        .unwrap_or_else(|| Reply::new(200, ""));
    let mut response = (
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        reply.body,
    )
        .into_response();
    for (n, v) in reply.headers {
        if let (Ok(n), Ok(v)) = (
            axum::http::HeaderName::from_bytes(n.as_bytes()),
            axum::http::HeaderValue::from_str(&v),
        ) {
            response.headers_mut().insert(n, v);
        }
    }
    response
}

impl MockServer {
    /// Starts a server on a free loopback port.
    pub async fn start() -> Self {
        let shared = Arc::new(Shared::default());
        let app = Router::new().fallback(handle).with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback port");
        let addr = listener.local_addr().expect("an address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, shared, task }
    }

    /// `http://127.0.0.1:<port>`.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Queues an answer for the next request it matches.
    pub fn reply_next(&self, reply: Reply) {
        self.shared.script.lock().unwrap().push_back(reply);
    }

    /// Answers every request it matches that no queued answer took.
    pub fn reply_always(&self, reply: Reply) {
        self.shared.standing.lock().unwrap().push(reply);
    }

    /// Every request so far, in order.
    pub fn requests(&self) -> Vec<Request> {
        self.shared.requests.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn post(server: &MockServer, path: &str, body: &str) -> String {
        let addr = server.url().trim_start_matches("http://").to_owned();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nhost: x\r\nx-test: 1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn it_records_and_answers_from_its_script() {
        let server = MockServer::start().await;
        server.reply_always(Reply::new(201, "always").on("/a"));
        server.reply_next(Reply::new(429, "slow").header("retry-after", "7").on("/a"));
        let first = post(&server, "/a/1", "one").await;
        assert!(first.starts_with("HTTP/1.1 429"), "{first}");
        assert!(first.contains("retry-after: 7"));
        assert!(
            post(&server, "/a/2", "two")
                .await
                .starts_with("HTTP/1.1 201")
        );
        assert!(
            post(&server, "/b", "three")
                .await
                .starts_with("HTTP/1.1 200")
        );
        let got = server.requests();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].path, "/a/1");
        assert_eq!(got[0].header("x-test"), Some("1"));
        assert_eq!(&got[2].body[..], b"three");
    }
}
