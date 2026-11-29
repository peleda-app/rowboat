//! The Original view, raw source and attachments through the content pipeline, and remote content consent.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use common::{add, until, wait_messages};
use rinse_mail::testing::{CORPUS, REMOTE_PNG};
use rowboat_api::{
    AccountId, ListQuery, MessageId, NodeApi, NodeError, ORIGINAL_VIEW_CSP, RemoteState, Scope,
};
use rowboat_node::testing::{TestNode, test_node_with_remote};
use rowboat_remote::testing::RecordingFetcher;
use rowboat_remote::{FetchRequest, RemoteError, RemoteFetcher};
use skein_core::Flags;
use skein_mail::testing::ServerControl;

const BANNER: &str = "https://images.example.com/banner.png";
const PIXEL: &str = "https://track.example.net/open.gif";

fn newsletter(from: &str, n: u32) -> Vec<u8> {
    format!(
        "From: {from}\r\nTo: ada@example.com\r\nSubject: Sale {n}\r\nMessage-ID: <sale{n}@shop.example>\r\nDate: Mon, 2 Nov 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Hello {n}</p><img src=\"{BANNER}\" width=\"600\" height=\"200\" alt=\"Banner\"><img src=\"{PIXEL}?u={n}\" width=\"1\" height=\"1\"><script>alert(1)</script><a href=\"https://shop.example/deals\">Deals</a></body></html>\r\n"
    )
    .into_bytes()
}

fn with_attachment() -> Vec<u8> {
    b"From: Bob <bob@example.org>\r\nTo: ada@example.com\r\nSubject: File\r\nMessage-ID: <file@example.org>\r\nDate: Mon, 2 Nov 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n--b\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8gZnJvbSB0aGUgYXR0YWNobWVudA==\r\n--b--\r\n".to_vec()
}

/// Records every URL handed to it, before any check, then defers to a recording fetcher.
#[derive(Default)]
struct Spy {
    asked: Mutex<Vec<String>>,
    inner: RecordingFetcher,
}

impl Spy {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl RemoteFetcher for Spy {
    async fn fetch(&self, request: FetchRequest) -> Result<Bytes, RemoteError> {
        self.asked.lock().unwrap().push(request.url.clone());
        self.inner.fetch(request).await
    }
}

/// Counts renders and, when told to, hands back original HTML with a script, as a compromised
/// worker would.
struct Watched {
    inner: rinse_mail_direct::DirectContent,
    renders: AtomicUsize,
    hostile: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl rinse_mail::Content for Watched {
    async fn render(
        &self,
        request: rinse_mail::RenderRequest,
    ) -> Result<rinse_mail::Rendered, rinse_mail::ContentError> {
        let original = request.options.want_original_html;
        if original {
            self.renders.fetch_add(1, Ordering::SeqCst);
        }
        let mut r = self.inner.render(request).await?;
        if original
            && self.hostile.load(Ordering::SeqCst)
            && let Some(h) = r.original_html.as_mut()
        {
            h.html
                .push_str("<img src=x onerror=alert(1)><script>steal()</script>");
        }
        Ok(r)
    }

    async fn decode_part(
        &self,
        request: rinse_mail::PartRequest,
    ) -> Result<rinse_mail::DecodedPart, rinse_mail::ContentError> {
        self.inner.decode_part(request).await
    }
}

async fn node(spy: &Arc<Spy>) -> (TestNode, AccountId) {
    spy.inner.serve(BANNER, REMOTE_PNG.to_vec());
    let t = test_node_with_remote(Some(spy.clone() as Arc<dyn RemoteFetcher>), None)
        .await
        .unwrap();
    let account = add(&t, "ada").await;
    (t, account)
}

async fn seed(t: &TestNode, mailbox: &str, raw: &[u8]) {
    t.fakes
        .server("ada")
        .add(mailbox, raw, Flags::default())
        .await;
}

async fn ids(api: &dyn NodeApi, account: &AccountId) -> Vec<MessageId> {
    api.list_messages(ListQuery {
        scope: Scope::All {
            account: Some(account.clone()),
        },
        unread_only: false,
        cursor: None,
        limit: 200,
    })
    .await
    .unwrap()
    .items
    .into_iter()
    .map(|e| e.id)
    .collect()
}

async fn by_subject(api: &dyn NodeApi, account: &AccountId, subject: &str) -> MessageId {
    let found = Arc::new(Mutex::new(None));
    until("the message to sync", || {
        let found = found.clone();
        async move {
            let page = api
                .list_messages(ListQuery {
                    scope: Scope::All {
                        account: Some(account.clone()),
                    },
                    unread_only: false,
                    cursor: None,
                    limit: 200,
                })
                .await
                .unwrap();
            let hit = page
                .items
                .into_iter()
                .find(|e| e.subject.as_deref() == Some(subject))
                .map(|e| e.id);
            let ok = hit.is_some();
            *found.lock().unwrap() = hit;
            ok
        }
    })
    .await;
    found.lock().unwrap().clone().unwrap()
}

#[tokio::test]
async fn nothing_leaves_before_the_person_allows_the_sender() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    let api = t.node.api();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 1)).await;
    let id = by_subject(&*api, &account, "Sale 1").await;
    let view = api.original_view(&account, &id).await.unwrap();
    assert_eq!(view.remote, RemoteState::Blocked { count: 1 });
    assert!(spy.asked().is_empty(), "a request left before consent");
    let html = view.html.unwrap();
    assert!(html.contains("peleda-remote:0"));
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(!html.contains("images.example.com") && !html.contains("track.example.net"));
    assert!(view.findings.scripts_removed >= 1);
    assert!(view.findings.tracking_pixels >= 1);
    assert_eq!(view.sender.unwrap().as_str(), "news@shop.example");
    assert_eq!(view.links, ["https://shop.example/deals"]);
    assert!(api.remote_content().await.unwrap().senders.is_empty());
    t.node.shutdown().await;
}

#[tokio::test]
async fn an_allowed_sender_loads_through_the_pipeline_and_tracking_pixels_never_load() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    let api = t.node.api();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 2)).await;
    let id = by_subject(&*api, &account, "Sale 2").await;
    api.original_view(&account, &id).await.unwrap();
    let list = api
        .set_remote_content(" News@Shop.example ", true)
        .await
        .unwrap();
    assert_eq!(list.senders, ["news@shop.example"]);
    let view = api.original_view(&account, &id).await.unwrap();
    assert_eq!(
        view.remote,
        RemoteState::Loaded {
            loaded: 1,
            failed: 0
        }
    );
    assert_eq!(spy.asked(), [BANNER]);
    let html = view.html.clone().unwrap();
    assert!(!html.contains("peleda-remote:") && !html.contains("https://images"));
    let banner = view
        .images
        .iter()
        .find(|i| (i.width, i.height) == (6, 2))
        .expect("the remote image comes back re-encoded");
    assert!(html.contains(&format!("peleda-image:{}", banner.id)));
    assert_ne!(
        banner.png.as_ref(),
        REMOTE_PNG,
        "never the bytes as fetched"
    );

    let again = api.original_view(&account, &id).await.unwrap();
    assert_eq!(again, view);
    assert_eq!(spy.asked().len(), 1, "the cached view asks nothing again");

    api.set_remote_content("news@shop.example", false)
        .await
        .unwrap();
    let after = api.original_view(&account, &id).await.unwrap();
    assert_eq!(after.remote, RemoteState::Blocked { count: 1 });
    assert_eq!(spy.asked().len(), 1, "withdrawn consent sends nothing");

    api.set_remote_content("shop.example", true).await.unwrap();
    seed(
        &t,
        "INBOX",
        &newsletter("Deals <deals@mail.shop.example>", 3),
    )
    .await;
    let other = by_subject(&*api, &account, "Sale 3").await;
    let domain = api.original_view(&account, &other).await.unwrap();
    assert!(matches!(
        domain.remote,
        RemoteState::Loaded { loaded: 1, .. }
    ));
    assert!(spy.asked().iter().all(|u| u == BANNER));
    t.node.shutdown().await;
}

#[tokio::test]
async fn an_allowed_sender_in_junk_or_among_several_senders_loads_nothing() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    let api = t.node.api();
    api.set_remote_content("shop.example", true).await.unwrap();
    t.fakes.server("ada").create_mailbox("Junk").await;
    seed(&t, "Junk", &newsletter("News <news@shop.example>", 4)).await;
    seed(
        &t,
        "INBOX",
        &newsletter("News <news@shop.example>, Eve <eve@attacker.example>", 5),
    )
    .await;
    let junk = by_subject(&*api, &account, "Sale 4").await;
    let pair = by_subject(&*api, &account, "Sale 5").await;
    until("the junk verdict", || async {
        api.get_message(&account, &junk)
            .await
            .map(|m| m.envelope.tags.iter().any(|t| t.as_str() == "spam.junk"))
            .unwrap_or(false)
    })
    .await;
    let v = api.original_view(&account, &junk).await.unwrap();
    assert_eq!(v.remote, RemoteState::Withheld { count: 1 });
    let v = api.original_view(&account, &pair).await.unwrap();
    assert_eq!(v.remote, RemoteState::Blocked { count: 1 });
    assert!(v.sender.is_none());
    assert!(spy.asked().is_empty());
    t.node.shutdown().await;
}

#[tokio::test]
async fn failed_and_oversized_remote_images_leave_the_view_whole() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    spy.inner.fail(BANNER, RemoteError::Timeout);
    let api = t.node.api();
    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 6)).await;
    let id = by_subject(&*api, &account, "Sale 6").await;
    let v = api.original_view(&account, &id).await.unwrap();
    assert_eq!(
        v.remote,
        RemoteState::Loaded {
            loaded: 0,
            failed: 1
        }
    );
    assert!(v.html.unwrap().contains("peleda-remote:0"));
    t.node.shutdown().await;
}

#[tokio::test]
async fn a_node_without_a_fetcher_never_loads() {
    let t = test_node_with_remote(None, None).await.unwrap();
    let account = add(&t, "ada").await;
    let api = t.node.api();
    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 7)).await;
    let id = by_subject(&*api, &account, "Sale 7").await;
    let v = api.original_view(&account, &id).await.unwrap();
    assert_eq!(v.remote, RemoteState::Unavailable { count: 1 });
    t.node.shutdown().await;
}

#[tokio::test]
async fn hostile_worker_html_is_refused_and_views_are_cached() {
    let content = Arc::new(Watched {
        inner: rinse_mail_direct::DirectContent::new(),
        renders: AtomicUsize::new(0),
        hostile: std::sync::atomic::AtomicBool::new(false),
    });
    let t = test_node_with_remote(None, Some(content.clone() as Arc<dyn rinse_mail::Content>))
        .await
        .unwrap();
    let account = add(&t, "ada").await;
    let api = t.node.api();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 8)).await;
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 9)).await;
    let a = by_subject(&*api, &account, "Sale 8").await;
    let b = by_subject(&*api, &account, "Sale 9").await;
    api.original_view(&account, &a).await.unwrap();
    api.original_view(&account, &a).await.unwrap();
    assert_eq!(content.renders.load(Ordering::SeqCst), 1);
    content.hostile.store(true, Ordering::SeqCst);
    assert_eq!(
        api.original_view(&account, &b).await,
        Err(NodeError::Unsupported)
    );
    t.node.shutdown().await;
}

#[tokio::test]
async fn the_hostile_corpus_never_reaches_the_network_or_the_view_unsafe() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    let api = t.node.api();
    for f in CORPUS {
        seed(&t, "INBOX", f.raw).await;
    }
    wait_messages(&*api, &account, CORPUS.len()).await;
    let all = ids(&*api, &account).await;
    let check = |view: &rowboat_api::OriginalView| {
        if let Some(html) = &view.html {
            assert!(rinse_mail::check_sanitized_html(html).is_ok());
            let lower = html.to_ascii_lowercase();
            for bad in [
                "<script",
                "<iframe",
                "src=\"http",
                "href=\"http",
                "href=\"javascript",
                "url(http",
            ] {
                assert!(!lower.contains(bad), "{bad}");
            }
        }
    };
    for id in &all {
        match api.original_view(&account, id).await {
            Ok(view) => {
                check(&view);
                assert!(matches!(
                    view.remote,
                    RemoteState::None | RemoteState::Blocked { .. } | RemoteState::Withheld { .. }
                ));
            }
            Err(e) => assert!(
                matches!(e, NodeError::Unsupported | NodeError::Busy),
                "{e:?}"
            ),
        }
    }
    assert!(
        spy.asked().is_empty(),
        "a hostile message reached the network"
    );

    for id in &all {
        let detail = api.get_message(&account, id).await.unwrap();
        for a in detail
            .envelope
            .from
            .iter()
            .filter_map(|a| a.address.as_deref())
        {
            let _ = api.set_remote_content(a, true).await;
        }
    }
    for id in &all {
        if let Ok(view) = api.original_view(&account, id).await {
            check(&view);
        }
    }
    assert!(
        !spy.asked().is_empty(),
        "consent for the corpus senders loads their public images"
    );
    for url in spy.asked() {
        assert!(
            rowboat_remote::url_ok(&url),
            "a hostile destination was asked for"
        );
        for host in [
            "localhost",
            "127.",
            "10.",
            "192.168.",
            "169.254.",
            ".internal",
            "[::1]",
        ] {
            assert!(!url.contains(host), "{host}");
        }
    }
    t.node.shutdown().await;
}

#[tokio::test]
async fn sources_and_attachments_go_through_the_pipeline_with_limits() {
    let t = test_node_with_remote(None, None).await.unwrap();
    let account = add(&t, "ada").await;
    let api = t.node.api();
    seed(&t, "INBOX", &with_attachment()).await;
    let id = by_subject(&*api, &account, "File").await;
    let source = api.message_source(&account, &id).await.unwrap();
    assert_eq!(source.bytes.as_ref(), with_attachment().as_slice());
    assert!(!source.truncated);
    let detail = api.get_message(&account, &id).await.unwrap();
    let part = detail
        .attachments
        .iter()
        .find(|a| a.name.as_deref() == Some("notes.txt"))
        .unwrap()
        .part;
    let file = api.attachment(&account, &id, part).await.unwrap();
    assert_eq!(file.bytes.as_ref(), b"hello from the attachment");
    assert_eq!(file.file_name.as_deref(), Some("notes.txt"));
    assert_eq!(
        api.attachment(&account, &id, 9_999).await,
        Err(NodeError::NotFound)
    );

    let big = format!(
        "From: a@example.org\r\nTo: ada@example.com\r\nSubject: Big\r\n\r\n{}\r\n",
        "x".repeat(rowboat_api::MAX_SOURCE_BYTES + 10)
    );
    seed(&t, "INBOX", big.as_bytes()).await;
    let id = by_subject(&*api, &account, "Big").await;
    let source = api.message_source(&account, &id).await.unwrap();
    assert!(source.truncated);
    assert_eq!(source.bytes.len(), rowboat_api::MAX_SOURCE_BYTES);
    assert_eq!(source.size, big.len() as u64);
    t.node.shutdown().await;
}

#[tokio::test]
async fn consent_is_a_device_record_with_its_checks() {
    let t = test_node_with_remote(None, None).await.unwrap();
    let api = t.node.api();
    assert_eq!(
        api.set_remote_content("not an address", true).await,
        Err(NodeError::InvalidInput)
    );
    for n in 0..rowboat_api::MAX_REMOTE_SENDERS {
        api.set_remote_content(&format!("s{n}@example.org"), true)
            .await
            .unwrap();
    }
    assert_eq!(
        api.set_remote_content("one-more@example.org", true).await,
        Err(NodeError::InvalidInput)
    );
    let list = api.remote_content().await.unwrap();
    assert_eq!(list.senders.len(), rowboat_api::MAX_REMOTE_SENDERS);
    let removals = (0..20).map(|n| {
        let api = api.clone();
        async move {
            api.set_remote_content(&format!("s{n}@example.org"), false)
                .await
        }
    });
    for r in futures::future::join_all(removals).await {
        r.unwrap();
    }
    assert_eq!(
        api.remote_content().await.unwrap().senders.len(),
        rowboat_api::MAX_REMOTE_SENDERS - 20,
        "concurrent changes are never lost"
    );
    assert!(ORIGINAL_VIEW_CSP.starts_with("default-src 'none'"));
    t.node.shutdown().await;
}

#[tokio::test]
async fn the_api_suites_hold() {
    let t = test_node_with_remote(None, None).await.unwrap();
    let api = t.node.api();
    rowboat_api::testing::validation(&*api).await;
    let account = add(&t, "ada").await;
    common::seed(&t, "ada", "INBOX", 3).await;
    wait_messages(&*api, &account, 3).await;
    rowboat_api::testing::seeded(&*api, &account).await;
    t.node.shutdown().await;
}

fn gallery(from: &str, n: u32, urls: &[String]) -> Vec<u8> {
    let imgs: String = urls
        .iter()
        .map(|u| format!("<img src=\"{u}\" width=\"600\" height=\"200\" alt=\"\">"))
        .collect();
    format!(
        "From: {from}\r\nTo: ada@example.com\r\nSubject: Gallery {n}\r\nMessage-ID: <gallery{n}@shop.example>\r\nDate: Mon, 2 Nov 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Look</p>{imgs}</body></html>\r\n"
    )
    .into_bytes()
}

/// Regression (review): the 16 MiB view budget was applied only after every image had been
/// downloaded and held, so one view could pull 32 x 4 MiB from a hostile sender.
#[tokio::test]
async fn the_view_budget_is_spent_before_fetching_never_after() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    let urls: Vec<String> = (0..5)
        .map(|i| format!("https://images.example.com/big{i}.png"))
        .collect();
    for u in &urls {
        spy.inner.serve(u, vec![0u8; 4 << 20]);
    }
    let api = t.node.api();
    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    seed(&t, "INBOX", &gallery("News <news@shop.example>", 1, &urls)).await;
    let id = by_subject(&*api, &account, "Gallery 1").await;
    let v = api.original_view(&account, &id).await.unwrap();
    let asked = spy.asked();
    assert_eq!(asked.len(), 4, "the fifth image is past the budget");
    assert!(!asked.contains(&urls[4]));
    assert_eq!(
        v.remote,
        RemoteState::Loaded {
            loaded: 0,
            failed: 5
        }
    );
    t.node.shutdown().await;
}

/// Regression (review): bodies that are not images were counted as loaded.
#[tokio::test]
async fn remote_bodies_that_do_not_decode_count_as_failed() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    spy.inner
        .serve(BANNER, b"<html><body>not an image</body></html>".to_vec());
    let api = t.node.api();
    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 10)).await;
    let id = by_subject(&*api, &account, "Sale 10").await;
    let v = api.original_view(&account, &id).await.unwrap();
    assert_eq!(
        v.remote,
        RemoteState::Loaded {
            loaded: 0,
            failed: 1
        }
    );
    t.node.shutdown().await;
}

/// Regression (review): a view whose images timed out once was cached, so they never loaded
/// again.
#[tokio::test]
async fn transient_fetch_failures_are_not_cached() {
    let spy = Arc::new(Spy::default());
    let (t, account) = node(&spy).await;
    spy.inner.fail(BANNER, RemoteError::Timeout);
    let api = t.node.api();
    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 11)).await;
    let id = by_subject(&*api, &account, "Sale 11").await;
    let v = api.original_view(&account, &id).await.unwrap();
    assert_eq!(
        v.remote,
        RemoteState::Loaded {
            loaded: 0,
            failed: 1
        }
    );
    spy.inner.serve(BANNER, REMOTE_PNG.to_vec());
    let v = api.original_view(&account, &id).await.unwrap();
    assert_eq!(spy.asked().len(), 2, "the failed image is asked for again");
    assert_eq!(
        v.remote,
        RemoteState::Loaded {
            loaded: 1,
            failed: 0
        }
    );
    let again = api.original_view(&account, &id).await.unwrap();
    assert_eq!(again, v);
    assert_eq!(spy.asked().len(), 2, "a whole view is cached");
    t.node.shutdown().await;
}

/// Holds the first original render, or the first fetch, until released.
#[derive(Default)]
struct Gate {
    armed: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Gate {
    async fn pass(&self) {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.entered.notify_one();
            self.release.notified().await;
        }
    }
}

struct GatedContent {
    inner: rinse_mail_direct::DirectContent,
    gate: Arc<Gate>,
}

#[async_trait::async_trait]
impl rinse_mail::Content for GatedContent {
    async fn render(
        &self,
        request: rinse_mail::RenderRequest,
    ) -> Result<rinse_mail::Rendered, rinse_mail::ContentError> {
        if request.options.want_original_html {
            self.gate.pass().await;
        }
        self.inner.render(request).await
    }

    async fn decode_part(
        &self,
        request: rinse_mail::PartRequest,
    ) -> Result<rinse_mail::DecodedPart, rinse_mail::ContentError> {
        self.inner.decode_part(request).await
    }
}

struct GatedFetcher {
    inner: Arc<Spy>,
    gate: Arc<Gate>,
}

#[async_trait::async_trait]
impl RemoteFetcher for GatedFetcher {
    async fn fetch(&self, request: FetchRequest) -> Result<Bytes, RemoteError> {
        self.gate.pass().await;
        self.inner.fetch(request).await
    }
}

/// Regression (review): a view that had already chosen to load remote images went on to ask
/// the sender, and cached the result, after the person withdrew consent.
#[tokio::test]
async fn withdrawing_consent_stops_views_in_flight() {
    let spy = Arc::new(Spy::default());
    spy.inner.serve(BANNER, REMOTE_PNG.to_vec());
    let render_gate = Arc::new(Gate::default());
    let fetch_gate = Arc::new(Gate::default());
    let content = Arc::new(GatedContent {
        inner: rinse_mail_direct::DirectContent::new(),
        gate: render_gate.clone(),
    });
    let fetcher = Arc::new(GatedFetcher {
        inner: spy.clone(),
        gate: fetch_gate.clone(),
    });
    let t = test_node_with_remote(
        Some(fetcher as Arc<dyn RemoteFetcher>),
        Some(content as Arc<dyn rinse_mail::Content>),
    )
    .await
    .unwrap();
    let account = add(&t, "ada").await;
    let api = t.node.api();
    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    seed(&t, "INBOX", &newsletter("News <news@shop.example>", 12)).await;
    let id = by_subject(&*api, &account, "Sale 12").await;

    render_gate.armed.store(true, Ordering::SeqCst);
    let view = {
        let (api, account, id) = (api.clone(), account.clone(), id.clone());
        tokio::spawn(async move { api.original_view(&account, &id).await })
    };
    render_gate.entered.notified().await;
    api.set_remote_content("news@shop.example", false)
        .await
        .unwrap();
    render_gate.release.notify_one();
    let v = view.await.unwrap().unwrap();
    assert!(spy.asked().is_empty(), "a request left after withdrawal");
    assert_eq!(v.remote, RemoteState::Blocked { count: 1 });

    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    fetch_gate.armed.store(true, Ordering::SeqCst);
    let view = {
        let (api, account, id) = (api.clone(), account.clone(), id.clone());
        tokio::spawn(async move { api.original_view(&account, &id).await })
    };
    fetch_gate.entered.notified().await;
    api.set_remote_content("news@shop.example", false)
        .await
        .unwrap();
    fetch_gate.release.notify_one();
    let v = view.await.unwrap().unwrap();
    assert_eq!(v.remote, RemoteState::Blocked { count: 1 });
    assert_eq!(spy.asked().len(), 1);

    api.set_remote_content("news@shop.example", true)
        .await
        .unwrap();
    let v = api.original_view(&account, &id).await.unwrap();
    assert!(matches!(v.remote, RemoteState::Loaded { loaded: 1, .. }));
    assert_eq!(
        spy.asked().len(),
        2,
        "the view finished after withdrawal was never cached"
    );
    t.node.shutdown().await;
}
