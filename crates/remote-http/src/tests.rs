use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rowboat_remote::testing::run;

use super::*;

const NAME: &str = "images.example.com";

#[derive(Default)]
struct Seen {
    requests: Mutex<Vec<(String, axum::http::HeaderMap)>>,
}

impl Seen {
    fn paths(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|(p, _)| p.clone())
            .collect()
    }
}

async fn handle(State((seen, port)): State<(Arc<Seen>, u16)>, req: Request) -> Response {
    let path = req.uri().path().to_owned();
    seen.requests
        .lock()
        .unwrap()
        .push((path.clone(), req.headers().clone()));
    let redirect = |to: String| {
        Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, to)
            .body(Body::empty())
            .unwrap()
    };
    match path.as_str() {
        "/a.png" => vec![7u8; 100].into_response(),
        "/big" => vec![0u8; 10_000].into_response(),
        "/chunked" => {
            let chunks = (0..10).map(|_| Ok::<_, std::io::Error>(vec![1u8; 1000]));
            Body::from_stream(futures::stream::iter(chunks)).into_response()
        }
        "/to-a" => redirect("/a.png".into()),
        "/to-localhost" => redirect(format!("http://localhost:{port}/secret")),
        "/to-loopback-ip" => redirect(format!("http://127.0.0.1:{port}/secret")),
        "/to-metadata" => redirect("http://169.254.169.254/latest/meta-data/".into()),
        "/loop" => redirect("/loop".into()),
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            vec![1u8].into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn server() -> (u16, Arc<Seen>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let app = Router::new()
        .fallback(handle)
        .with_state((seen.clone(), port));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (port, seen)
}

fn loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn req(port: u16, path: &str) -> FetchRequest {
    FetchRequest {
        url: format!("http://{NAME}:{port}{path}"),
        max_bytes: 4096,
        timeout_ms: 5_000,
    }
}

#[tokio::test]
async fn conforms() {
    run(&HttpFetcher::new().unwrap()).await;
    run(&HttpFetcher::for_tests(&[(NAME, loopback())], true).unwrap()).await;
}

#[tokio::test]
async fn fetches_and_sends_nothing_that_identifies() {
    let (port, seen) = server().await;
    let f = HttpFetcher::for_tests(&[(NAME, loopback())], true).unwrap();
    let body = f.fetch(req(port, "/a.png")).await.unwrap();
    assert_eq!(body.as_ref(), &[7u8; 100][..]);
    let requests = seen.requests.lock().unwrap();
    let (_, headers) = &requests[0];
    assert_eq!(headers.get(header::USER_AGENT).unwrap(), USER_AGENT);
    for absent in [
        header::COOKIE,
        header::REFERER,
        header::AUTHORIZATION,
        header::ACCEPT_ENCODING,
        header::ORIGIN,
    ] {
        assert!(headers.get(&absent).is_none(), "{absent}");
    }
}

#[tokio::test]
async fn a_public_name_resolving_to_loopback_is_never_dialed() {
    let (port, seen) = server().await;
    let f = HttpFetcher::for_tests(&[(NAME, loopback())], false).unwrap();
    assert_eq!(
        f.fetch(req(port, "/a.png")).await,
        Err(RemoteError::Refused)
    );
    assert!(seen.paths().is_empty());
}

#[tokio::test]
async fn names_resolving_to_private_or_metadata_addresses_are_refused() {
    for ip in [
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "::1",
        "fd00::1",
    ] {
        let f = HttpFetcher::for_tests(&[(NAME, ip.parse().unwrap())], false).unwrap();
        assert_eq!(
            f.fetch(req(80, "/a.png")).await,
            Err(RemoteError::Refused),
            "{ip}"
        );
    }
}

#[tokio::test]
async fn unknown_names_are_unreachable() {
    let f = HttpFetcher::for_tests(&[], true).unwrap();
    assert_eq!(
        f.fetch(req(80, "/a.png")).await,
        Err(RemoteError::Unreachable)
    );
}

#[tokio::test]
async fn redirects_are_followed_only_to_public_destinations() {
    let (port, seen) = server().await;
    let f = HttpFetcher::for_tests(&[(NAME, loopback())], true).unwrap();
    assert_eq!(f.fetch(req(port, "/to-a")).await.unwrap().len(), 100);
    for path in ["/to-localhost", "/to-loopback-ip", "/to-metadata"] {
        assert_eq!(
            f.fetch(req(port, path)).await,
            Err(RemoteError::Refused),
            "{path}"
        );
    }
    assert!(!seen.paths().iter().any(|p| p == "/secret"));
}

#[tokio::test]
async fn redirect_chains_stop_after_the_limit() {
    let (port, seen) = server().await;
    let f = HttpFetcher::for_tests(&[(NAME, loopback())], true).unwrap();
    assert_eq!(f.fetch(req(port, "/loop")).await, Err(RemoteError::Failed));
    assert_eq!(seen.paths().len(), MAX_REDIRECTS + 1);
}

#[tokio::test]
async fn bodies_over_the_cap_are_refused_announced_or_streamed() {
    let (port, _) = server().await;
    let f = HttpFetcher::for_tests(&[(NAME, loopback())], true).unwrap();
    for path in ["/big", "/chunked"] {
        assert_eq!(
            f.fetch(req(port, path)).await,
            Err(RemoteError::TooLarge),
            "{path}"
        );
    }
    let roomy = FetchRequest {
        max_bytes: 10_000,
        ..req(port, "/chunked")
    };
    assert_eq!(f.fetch(roomy).await.unwrap().len(), 10_000);
}

#[tokio::test]
async fn failures_and_slow_answers_are_typed() {
    let (port, _) = server().await;
    let f = HttpFetcher::for_tests(&[(NAME, loopback())], true).unwrap();
    assert_eq!(
        f.fetch(req(port, "/missing")).await,
        Err(RemoteError::Failed)
    );
    let quick = FetchRequest {
        timeout_ms: 200,
        ..req(port, "/slow")
    };
    assert_eq!(f.fetch(quick).await, Err(RemoteError::Timeout));
}
