//! The Original view, the raw source and attachments: every untrusted part goes through the
//! content pipeline the app handed in (rinse's sandboxed workers on devices and on the server),
//! is checked here whatever produced it, and remote images are requested only with the person's
//! consent for the sender.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::StreamExt;
use rinse_mail::{
    ContentError, ContentLimits, PartRequest, RemoteImage, RenderOptions, RenderRequest, Rendered,
    check_sanitized_html, verify_decoded_part, verify_rendered,
};
use rowboat_api::{
    AccountId, AttachmentFile, EmailAddress, MAX_SOURCE_BYTES, MAX_VIEW_REMOTE_IMAGES, MessageId,
    MessageSource, NodeError, OriginalFindings, OriginalImage, OriginalView, RemoteSenders,
    RemoteState,
};
use rowboat_group::records::RecordKey;
use rowboat_remote::{FetchRequest, RemoteError, RemoteFetcher};
use tokio::sync::Semaphore;
use tracing::debug;

use crate::api::{Api, db};

/// Longest side of an image in the view.
pub(crate) const VIEW_IMAGE_PX: u32 = 1_600;
/// Most bytes of one remote image.
pub(crate) const REMOTE_IMAGE_BYTES: u64 = 4 << 20;
/// Most bytes of every remote image of one view together.
pub(crate) const REMOTE_VIEW_BYTES: u64 = 16 << 20;
/// Most milliseconds for one remote image.
pub(crate) const REMOTE_IMAGE_MS: u64 = 10_000;
/// Remote images requested at once for one view.
const REMOTE_PARALLEL: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Blocked,
    Withheld,
    Unavailable,
    Remote,
}

type Key = (String, String, Mode);

/// Views kept by size, oldest out first.
pub(crate) struct ViewCache {
    cap: usize,
    used: usize,
    entries: BTreeMap<Key, (Arc<OriginalView>, usize)>,
    order: VecDeque<Key>,
}

impl ViewCache {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            used: 0,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &Key) -> Option<Arc<OriginalView>> {
        self.entries.get(key).map(|(v, _)| v.clone())
    }

    fn put(&mut self, key: Key, view: Arc<OriginalView>) {
        let size = weight(&view);
        if size > self.cap {
            return;
        }
        if let Some((_, old)) = self.entries.remove(&key) {
            self.used -= old;
            self.order.retain(|k| k != &key);
        }
        while self.used + size > self.cap {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, s)) = self.entries.remove(&oldest) {
                self.used -= s;
            }
        }
        self.used += size;
        self.order.push_back(key.clone());
        self.entries.insert(key, (view, size));
    }

    fn drop_remote(&mut self) {
        let gone: Vec<Key> = self
            .entries
            .keys()
            .filter(|k| k.2 == Mode::Remote)
            .cloned()
            .collect();
        for k in gone {
            if let Some((_, s)) = self.entries.remove(&k) {
                self.used -= s;
            }
            self.order.retain(|o| o != &k);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn weight(view: &OriginalView) -> usize {
    view.html.as_ref().map_or(0, String::len)
        + view.images.iter().map(|i| i.png.len() + 64).sum::<usize>()
        + view.links.iter().map(String::len).sum::<usize>()
        + 256
}

/// The node's Original view state: the fetcher, the cache and the permits every render shares
/// with the parser adapter.
pub(crate) struct Original {
    pub fetcher: Option<Arc<dyn RemoteFetcher>>,
    pub permits: Arc<Semaphore>,
    cache: Mutex<ViewCache>,
    consent: tokio::sync::Mutex<()>,
    withdrawals: AtomicU64,
}

impl Original {
    pub(crate) fn new(
        fetcher: Option<Arc<dyn RemoteFetcher>>,
        workers: usize,
        cache_bytes: usize,
    ) -> Self {
        Self {
            fetcher,
            permits: Arc::new(Semaphore::new(workers.max(1))),
            cache: Mutex::new(ViewCache::new(cache_bytes)),
            consent: tokio::sync::Mutex::new(()),
            withdrawals: AtomicU64::new(0),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, ViewCache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn withdrawals(&self) -> u64 {
        self.withdrawals.load(Ordering::SeqCst)
    }
}

/// What [`Api::fetch_remote`] got: the images, how many it did not get, and whether any of
/// those might come next time.
struct Fetched {
    images: Vec<RemoteImage>,
    failed: u32,
    transient: bool,
}

/// Takes up to `want` bytes from `budget`, never below zero.
fn reserve(budget: &AtomicU64, want: u64) -> u64 {
    let mut left = budget.load(Ordering::SeqCst);
    loop {
        let take = want.min(left);
        if take == 0 {
            return 0;
        }
        match budget.compare_exchange(left, left - take, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return take,
            Err(now) => left = now,
        }
    }
}

/// The request the view renders with: original HTML, images at [`VIEW_IMAGE_PX`], the remote
/// images given.
pub(crate) fn view_request(raw: &Bytes, remote: Vec<RemoteImage>) -> RenderRequest {
    RenderRequest {
        raw: raw.clone(),
        options: RenderOptions {
            want_original_html: true,
            max_image_px: VIEW_IMAGE_PX,
            remote_images: remote,
        },
        limits: ContentLimits::default(),
    }
}

fn content_error(e: ContentError) -> NodeError {
    match e {
        ContentError::Unavailable => NodeError::Unavailable,
        ContentError::Timeout => NodeError::Busy,
        ContentError::PartNotFound => NodeError::NotFound,
        ContentError::InputTooLarge
        | ContentError::LimitExceeded(_)
        | ContentError::Malformed
        | ContentError::Crashed => NodeError::Unsupported,
    }
}

fn findings(r: &Rendered) -> OriginalFindings {
    let f = &r.findings;
    OriginalFindings {
        scripts_removed: f.scripts_removed,
        active_content_removed: f.active_content_removed,
        remote_references: f.remote_references,
        tracking_pixels: f.tracking_pixels,
        images_dropped: f.images_dropped,
        hidden_content: f.hidden_content,
        truncated: f.truncated,
        damaged_structure: f.damaged_structure,
    }
}

/// The group's remote content consent as the records hold it now.
pub(crate) async fn senders(core: &crate::boot::Core) -> Result<RemoteSenders, NodeError> {
    crate::push::ensure_loaded(core).await;
    let m = core.group.membership()?;
    Ok(core.notifier.remote_senders(&m))
}

impl Api {
    async fn render(&self, request: RenderRequest) -> Result<Rendered, NodeError> {
        let core = self.core();
        let out = {
            let _permit = core
                .original
                .permits
                .acquire()
                .await
                .map_err(|_| NodeError::Unavailable)?;
            core.content.render(request.clone()).await
        };
        let out = out.map_err(|e| {
            debug!(error = %e, "the content pipeline refused a message for the original view");
            content_error(e)
        })?;
        verify_rendered(&request, &out).map_err(|_| NodeError::Unsupported)?;
        if let Some(html) = &out.original_html {
            check_sanitized_html(&html.html).map_err(|_| NodeError::Unsupported)?;
        }
        Ok(out)
    }

    async fn fetch_remote(&self, urls: &[String], withdrawals: u64) -> Fetched {
        let original = &self.core().original;
        let Some(fetcher) = original.fetcher.clone() else {
            return Fetched {
                images: Vec::new(),
                failed: urls.len() as u32,
                transient: false,
            };
        };
        let wanted: Vec<String> = urls
            .iter()
            .take(MAX_VIEW_REMOTE_IMAGES)
            .filter(|u| rowboat_remote::url_ok(u))
            .cloned()
            .collect();
        let skipped = urls.len() - wanted.len();
        let budget = Arc::new(AtomicU64::new(REMOTE_VIEW_BYTES));
        let results: Vec<Result<RemoteImage, Option<RemoteError>>> = futures::stream::iter(wanted)
            .map(|url| {
                let fetcher = fetcher.clone();
                let budget = budget.clone();
                async move {
                    if original.withdrawals() != withdrawals {
                        return Err(None);
                    }
                    let cap = reserve(&budget, REMOTE_IMAGE_BYTES);
                    if cap == 0 {
                        return Err(None);
                    }
                    let got = fetcher
                        .fetch(FetchRequest {
                            url: url.clone(),
                            max_bytes: cap,
                            timeout_ms: REMOTE_IMAGE_MS,
                        })
                        .await;
                    let used = match &got {
                        Ok(bytes) => (bytes.len() as u64).min(cap),
                        Err(_) => 0,
                    };
                    budget.fetch_add(cap - used, Ordering::SeqCst);
                    match got {
                        Ok(bytes) if bytes.len() as u64 <= cap => Ok(RemoteImage { url, bytes }),
                        Ok(_) => Err(Some(RemoteError::TooLarge)),
                        Err(e) => Err(Some(e)),
                    }
                }
            })
            .buffered(REMOTE_PARALLEL)
            .collect()
            .await;
        let mut out = Fetched {
            images: Vec::new(),
            failed: skipped as u32,
            transient: false,
        };
        for r in results {
            match r {
                Ok(img) => out.images.push(img),
                Err(e) => {
                    out.failed += 1;
                    out.transient |= matches!(
                        e,
                        Some(RemoteError::Timeout | RemoteError::Unreachable | RemoteError::Failed)
                    );
                }
            }
        }
        out
    }

    pub(crate) async fn original_view_impl(
        &self,
        account: &AccountId,
        message: &MessageId,
    ) -> Result<OriginalView, NodeError> {
        self.unlocked()?;
        self.meta(account).await?;
        let name = account.to_string();
        let id = message.to_string();
        let (n, i) = (name.clone(), id.clone());
        let detail = db(&self.core().store, move |s| s.message(&n, &i))
            .await?
            .ok_or(NodeError::NotFound)?;
        let sender = match detail.envelope.from.as_slice() {
            [one] => one
                .address
                .as_deref()
                .and_then(|a| EmailAddress::new(a.trim()).ok()),
            _ => None,
        };
        let withdrawals = self.core().original.withdrawals();
        let rules = senders(self.core()).await?;
        let suspect = !detail.envelope.available
            || detail
                .envelope
                .tags
                .iter()
                .any(|t| t == "spam.junk" || t == "spam.suspicious");
        let mode = match &sender {
            Some(s) if rules.allows(s.as_str()) => {
                if suspect {
                    Mode::Withheld
                } else if self.core().original.fetcher.is_none() {
                    Mode::Unavailable
                } else {
                    Mode::Remote
                }
            }
            _ => Mode::Blocked,
        };
        let key = (name.clone(), id.clone(), mode);
        if let Some(hit) = self.core().original.cache().get(&key) {
            return Ok((*hit).clone());
        }
        let raw = self.message_raw_checked(account, message).await?;
        let first = self.render(view_request(&raw, Vec::new())).await?;
        let count = first.remote_images.len() as u32;
        let withdrawn = || self.core().original.withdrawals() != withdrawals;
        let mut cache = true;
        let (rendered, remote) = match mode {
            _ if count == 0 => (first, RemoteState::None),
            Mode::Blocked => (first, RemoteState::Blocked { count }),
            Mode::Withheld => (first, RemoteState::Withheld { count }),
            Mode::Unavailable => (first, RemoteState::Unavailable { count }),
            Mode::Remote if withdrawn() => {
                cache = false;
                (first, RemoteState::Blocked { count })
            }
            Mode::Remote => {
                let fetched = self.fetch_remote(&first.remote_images, withdrawals).await;
                cache = !fetched.transient;
                if withdrawn() {
                    cache = false;
                    (first, RemoteState::Blocked { count })
                } else if fetched.images.is_empty() {
                    let failed = fetched.failed;
                    (first, RemoteState::Loaded { loaded: 0, failed })
                } else {
                    let asked = fetched.images.len() as u32;
                    let second = self.render(view_request(&raw, fetched.images)).await?;
                    let left = second.remote_images.len() as u32;
                    let dropped = second
                        .findings
                        .images_dropped
                        .saturating_sub(first.findings.images_dropped);
                    let loaded = count
                        .saturating_sub(left)
                        .min(asked)
                        .saturating_sub(dropped);
                    let failed = fetched.failed.max(count.saturating_sub(loaded));
                    (second, RemoteState::Loaded { loaded, failed })
                }
            }
        };
        let view = OriginalView {
            findings: findings(&rendered),
            html: rendered.original_html.as_ref().map(|h| h.html.clone()),
            links: rendered
                .original_html
                .as_ref()
                .map(|h| h.links.iter().map(|l| l.as_str().to_owned()).collect())
                .unwrap_or_default(),
            images: rendered
                .images
                .into_iter()
                .map(|i| OriginalImage {
                    id: i.id,
                    width: i.width,
                    height: i.height,
                    png: i.png,
                })
                .collect(),
            sender,
            remote,
        };
        if cache {
            let mut views = self.core().original.cache();
            if !withdrawn() {
                views.put(key, Arc::new(view.clone()));
            }
        }
        Ok(view)
    }

    pub(crate) async fn message_source_impl(
        &self,
        account: &AccountId,
        message: &MessageId,
    ) -> Result<MessageSource, NodeError> {
        let raw = self.message_raw_checked(account, message).await?;
        let size = raw.len() as u64;
        let truncated = raw.len() > MAX_SOURCE_BYTES;
        Ok(MessageSource {
            bytes: raw.slice(..raw.len().min(MAX_SOURCE_BYTES)),
            size,
            truncated,
        })
    }

    pub(crate) async fn attachment_impl(
        &self,
        account: &AccountId,
        message: &MessageId,
        part: u32,
    ) -> Result<AttachmentFile, NodeError> {
        let raw = self.message_raw_checked(account, message).await?;
        let request = PartRequest {
            raw,
            part,
            limits: ContentLimits::default(),
        };
        let core = self.core();
        let out = {
            let _permit = core
                .original
                .permits
                .acquire()
                .await
                .map_err(|_| NodeError::Unavailable)?;
            core.content.decode_part(request.clone()).await
        }
        .map_err(content_error)?;
        verify_decoded_part(&request, &out).map_err(|_| NodeError::Unsupported)?;
        Ok(AttachmentFile {
            part: out.part,
            file_name: out.file_name,
            media_type: out.media_type,
            bytes: out.bytes,
        })
    }

    pub(crate) async fn set_remote_content_impl(
        &self,
        sender: &str,
        allowed: bool,
    ) -> Result<RemoteSenders, NodeError> {
        rowboat_api::original::remote_sender(sender)?;
        self.unlocked()?;
        let core = self.core();
        let _one_at_a_time = core.original.consent.lock().await;
        let next = senders(core)
            .await?
            .with(sender, allowed)
            .map_err(|_| NodeError::InvalidInput)?;
        crate::push::write_record(core, RecordKey::RemoteContent, Some(next.encode())).await?;
        if !allowed {
            core.original.withdrawals.fetch_add(1, Ordering::SeqCst);
            core.original.cache().drop_remote();
        }
        senders(core).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(html: &str) -> Arc<OriginalView> {
        Arc::new(OriginalView {
            html: Some(html.to_owned()),
            images: Vec::new(),
            links: Vec::new(),
            sender: None,
            remote: RemoteState::None,
            findings: OriginalFindings::default(),
        })
    }

    fn key(n: u8, mode: Mode) -> Key {
        ("a".into(), format!("{n}"), mode)
    }

    #[test]
    fn the_cache_stays_under_its_cap_and_drops_the_oldest_first() {
        let mut c = ViewCache::new(4_000);
        for n in 0..10 {
            c.put(key(n, Mode::Blocked), view(&"x".repeat(1_000)));
            assert!(c.used <= 4_000);
        }
        assert!(c.get(&key(0, Mode::Blocked)).is_none());
        assert!(c.get(&key(9, Mode::Blocked)).is_some());
        c.put(key(99, Mode::Blocked), view(&"x".repeat(10_000)));
        assert!(c.get(&key(99, Mode::Blocked)).is_none(), "too big to keep");
        c.put(key(9, Mode::Blocked), view("short"));
        assert_eq!(
            c.order
                .iter()
                .filter(|k| **k == key(9, Mode::Blocked))
                .count(),
            1
        );
        assert_eq!(c.used, c.entries.values().map(|(_, s)| s).sum::<usize>());
    }

    #[test]
    fn withdrawn_consent_drops_every_remote_view() {
        let mut c = ViewCache::new(100_000);
        c.put(key(1, Mode::Remote), view("r"));
        c.put(key(1, Mode::Blocked), view("b"));
        c.put(key(2, Mode::Remote), view("r"));
        c.drop_remote();
        assert_eq!(c.len(), 1);
        assert!(c.get(&key(1, Mode::Blocked)).is_some());
        assert_eq!(c.used, c.entries.values().map(|(_, s)| s).sum::<usize>());
    }

    #[test]
    fn reservations_never_take_more_than_the_budget() {
        let budget = Arc::new(AtomicU64::new(REMOTE_VIEW_BYTES));
        let taken: u64 = std::thread::scope(|s| {
            let handles: Vec<_> = (0..32)
                .map(|_| s.spawn(|| reserve(&budget, REMOTE_IMAGE_BYTES)))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(taken, REMOTE_VIEW_BYTES);
        assert_eq!(budget.load(Ordering::SeqCst), 0);
        assert_eq!(reserve(&budget, 1), 0);
        budget.store(10, Ordering::SeqCst);
        assert_eq!(reserve(&budget, REMOTE_IMAGE_BYTES), 10);
    }

    #[test]
    fn content_errors_map_to_kinds() {
        assert_eq!(
            content_error(ContentError::Unavailable),
            NodeError::Unavailable
        );
        assert_eq!(content_error(ContentError::Timeout), NodeError::Busy);
        assert_eq!(
            content_error(ContentError::PartNotFound),
            NodeError::NotFound
        );
        assert_eq!(content_error(ContentError::Crashed), NodeError::Unsupported);
        assert_eq!(
            content_error(ContentError::InputTooLarge),
            NodeError::Unsupported
        );
    }
}
