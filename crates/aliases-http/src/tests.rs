use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, Request, Response, StatusCode};

use super::*;

type Seen = Arc<Mutex<Vec<(String, HeaderMap)>>>;

async fn serve(seen: Seen) -> String {
    let app = axum::Router::new().fallback(move |req: Request<Body>| {
        let seen = seen.clone();
        async move {
            let path = req
                .uri()
                .path_and_query()
                .map(|p| p.to_string())
                .unwrap_or_default();
            seen.lock()
                .unwrap()
                .push((path.clone(), req.headers().clone()));
            let reply = |status: u16, headers: &[(&str, &str)], body: Body| {
                let mut r = Response::builder().status(StatusCode::from_u16(status).unwrap());
                for (k, v) in headers {
                    r = r.header(*k, *v);
                }
                r.body(body).unwrap()
            };
            match path.as_str() {
                "/ok" => reply(200, &[], Body::from("{\"a\":1}")),
                "/unauthorized" => reply(401, &[], Body::empty()),
                "/throttled" => reply(429, &[("retry-after", "12")], Body::empty()),
                "/throttled-date" => reply(
                    429,
                    &[("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT")],
                    Body::empty(),
                ),
                "/down" => reply(503, &[], Body::empty()),
                "/redirect" => reply(302, &[("location", "/ok")], Body::empty()),
                "/announced" => reply(
                    200,
                    &[("content-length", &(MAX_BODY + 1).to_string())],
                    Body::from(vec![b'x'; MAX_BODY + 1]),
                ),
                "/streamed" => {
                    let chunks = (0..20).map(|_| Ok::<_, std::io::Error>(vec![b'x'; 64 * 1024]));
                    reply(200, &[], Body::from_stream(futures::stream::iter(chunks)))
                }
                "/hang" => {
                    std::future::pending::<()>().await;
                    reply(200, &[], Body::empty())
                }
                _ => reply(404, &[], Body::empty()),
            }
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

async fn http(seen: &Seen) -> Http {
    Http::new(&serve(seen.clone()).await, Duration::from_millis(500)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn statuses_every_service_means_alike() {
    let seen = Seen::default();
    let h = http(&seen).await;
    let ok = h.call(Method::Get, "/ok", &[], None).await.unwrap();
    assert_eq!((ok.status, ok.body.as_slice()), (200, &b"{\"a\":1}"[..]));
    assert_eq!(
        h.call(Method::Get, "/unauthorized", &[], None).await,
        Err(Failure::Unauthorized)
    );
    assert_eq!(
        h.call(Method::Get, "/throttled", &[], None).await,
        Err(Failure::Throttled(Some(12)))
    );
    assert_eq!(
        h.call(Method::Get, "/throttled-date", &[], None).await,
        Err(Failure::Throttled(None))
    );
    assert_eq!(
        h.call(Method::Get, "/down", &[], None).await,
        Err(Failure::ServerError)
    );
    assert_eq!(
        h.call(Method::Get, "/missing", &[], None)
            .await
            .unwrap()
            .status,
        404
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_never_followed() {
    let seen = Seen::default();
    let h = http(&seen).await;
    let key = Header::sensitive(b"secret-key").unwrap();
    let got = h
        .call(Method::Get, "/redirect", &[("authentication", &key)], None)
        .await
        .unwrap();
    assert_eq!(got.status, 302);
    let paths: Vec<String> = seen.lock().unwrap().iter().map(|s| s.0.clone()).collect();
    assert_eq!(paths, vec!["/redirect".to_owned()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_answers_are_refused() {
    let seen = Seen::default();
    let h = http(&seen).await;
    assert_eq!(
        h.call(Method::Get, "/announced", &[], None).await,
        Err(Failure::TooLarge)
    );
    assert_eq!(
        h.call(Method::Get, "/streamed", &[], None).await,
        Err(Failure::TooLarge)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hanging_service_times_out() {
    let seen = Seen::default();
    let h = http(&seen).await;
    assert_eq!(
        h.call(Method::Get, "/hang", &[], None).await,
        Err(Failure::Unreachable)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_port_is_unreachable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let h = Http::new(&format!("http://{addr}"), Duration::from_millis(500)).unwrap();
    assert_eq!(
        h.call(Method::Get, "/ok", &[], None).await,
        Err(Failure::Unreachable)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn paths_must_be_paths() {
    let seen = Seen::default();
    let h = http(&seen).await;
    for bad in ["ok", "//evil.example/ok", "/a b", "/a\r\nx: y", ""] {
        assert_eq!(
            h.call(Method::Get, bad, &[], None).await,
            Err(Failure::BadPath)
        );
    }
    let long = format!("/{}", "a".repeat(MAX_PATH));
    assert_eq!(
        h.call(Method::Get, &long, &[], None).await,
        Err(Failure::BadPath)
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_and_bodies_reach_the_service() {
    let seen = Seen::default();
    let h = http(&seen).await;
    let key = Header::sensitive(b"Bearer abc").unwrap();
    h.call(
        Method::Post,
        "/ok",
        &[("authorization", &key)],
        Some("{}".into()),
    )
    .await
    .unwrap();
    let (_, headers) = seen.lock().unwrap()[0].clone();
    assert_eq!(headers["authorization"], "Bearer abc");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(headers["accept"], "application/json");
    assert_eq!(format!("{key:?}"), "Header(..)");
}

#[test]
fn header_values_are_checked() {
    assert!(Header::sensitive(b"").is_none());
    assert!(Header::sensitive(b"a\r\nb").is_none());
    assert!(Header::sensitive(&[0xff]).is_none());
    assert!(Header::plain("XMLHttpRequest").is_some());
}

#[test]
fn endpoints_are_https_or_loopback() {
    assert!(endpoint_ok("https://app.example.net"));
    assert!(endpoint_ok("http://127.0.0.1:8080"));
    assert!(endpoint_ok("http://[::1]:8080"));
    assert!(endpoint_ok("http://localhost:1"));
    assert!(!endpoint_ok("http://app.example.net"));
    assert!(!endpoint_ok("http://10.0.0.1"));
    assert!(!endpoint_ok("https://user:pw@app.example.net"));
    assert!(!endpoint_ok("https://app.example.net/?key=1"));
    assert!(!endpoint_ok("https://app.example.net/#x"));
    assert!(!endpoint_ok("ftp://app.example.net"));
    assert!(!endpoint_ok("not a url"));
    assert_eq!(
        Http::new("http://app.example.net", Duration::from_secs(1)).err(),
        Some(Setup::Endpoint)
    );
}

#[test]
fn retry_after_is_seconds_and_capped() {
    assert_eq!(retry_after(Some("30")), Some(30));
    assert_eq!(retry_after(Some(" 7 ")), Some(7));
    assert_eq!(retry_after(Some("99999999999")), Some(MAX_RETRY_AFTER_SECS));
    assert_eq!(retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")), None);
    assert_eq!(retry_after(Some("-1")), None);
    assert_eq!(retry_after(None), None);
}

const CHILD_TARGET: &str = "ROWBOAT_ALIASES_HTTP_CHILD_TARGET";

#[tokio::test(flavor = "multi_thread")]
async fn loopback_child_reaches_its_endpoint() {
    let Ok(target) = std::env::var(CHILD_TARGET) else {
        return;
    };
    let h = Http::new(&target, Duration::from_millis(1500)).unwrap();
    let key = Header::sensitive(b"Bearer proxy-test-key").unwrap();
    let ok = h
        .call(Method::Get, "/ok", &[("authorization", &key)], None)
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn system_proxies_never_see_a_loopback_endpoint() {
    let seen = Seen::default();
    let target = serve(seen.clone()).await.replacen("http", "HTTP", 1);
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let proxied = Arc::new(Mutex::new(0usize));
    let count = proxied.clone();
    tokio::spawn(async move {
        while let Ok((conn, _)) = proxy.accept().await {
            *count.lock().unwrap() += 1;
            std::mem::forget(conn);
        }
    });
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "tests::loopback_child_reaches_its_endpoint"])
        .env(CHILD_TARGET, &target)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        child.env(var, &proxy_url);
    }
    let status = child.status().await.unwrap();
    assert_eq!(
        *proxied.lock().unwrap(),
        0,
        "the request went through the proxy"
    );
    assert!(status.success());
    assert!(seen.lock().unwrap().iter().any(|(p, _)| p == "/ok"));
}

#[test]
fn timestamps_are_utc_and_strict() {
    assert_eq!(timestamp("1970-01-01 00:00:00"), Some(0));
    assert_eq!(
        timestamp("2023-06-01T12:30:00.123456Z"),
        Some(1_685_622_600_000)
    );
    for bad in [
        "",
        "2023-06-01",
        "1969-12-31T23:59:59Z",
        "2023-02-30x12:00:00",
    ] {
        assert_eq!(timestamp(bad), None);
    }
}
