//! When the group's server is silent (GROUP.md, "When the server is silent"; question 70).
//!
//! - [`ServerWatch`] decides, from this device's own contact with the server, when the server is
//!   silent (no successful call for the takeover delay, or a verified leaving notice followed by
//!   a failed probe) and when it is back (it answered without a break for the return delay, which
//!   doubles for a server that keeps coming and going).
//! - While the server is silent the devices pick a fallback arbiter among themselves:
//!   [`candidates`] in a fixed order (desktops before phones, then by key), the first one that
//!   answers, a node taking the role itself only after a delay that grows with its rank.
//! - [`Leaving`] is the server's signed notice on a graceful shutdown.
//! - [`GapWatch`] is the server's memory of how long each device was silent to it, and [`admit`]
//!   the rule by which a node follows a head whose fence a fallback arbiter granted.
//! - In a group of devices only (question 47) the same device-hosted arbiter decides all the
//!   time: [`device_lead`] says who may lead an account from its last writer, and a device that
//!   goes to sleep sends the others a signed going-to-sleep notice ([`Leaving::sign_asleep`]).

use std::collections::HashMap;
use std::time::Duration;

use baton_identity::{Identity, PublicKey, Signature};
use baton_lease::NodeClass;
use rowboat_group::Membership;
use rowboat_sync::GrantKind;
use serde::{Deserialize, Serialize};

/// The link protocol of leaving notices.
pub(crate) const LEAVING_PROTOCOL: &str = "leaving";
/// The signing context of a leaving notice.
pub(crate) const LEAVING_CONTEXT: &str = "rowboat-leaving-v1";
/// The signing context of a device's going-to-sleep notice (a group without a server).
pub(crate) const ASLEEP_CONTEXT: &str = "rowboat-asleep-v1";
/// The largest leaving notice, in bytes.
pub(crate) const MAX_LEAVING: usize = 512;
/// How far a leaving notice's time may lie from the receiver's clock, in milliseconds.
pub(crate) const LEAVING_SKEW_MS: i64 = 5 * 60_000;
const LEAVING_VERSION: u8 = 1;
const MAX_FLAPS: u32 = 3;

/// The timing of fallback arbitration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackTiming {
    /// How long the server must be silent before devices take over (5 minutes by default).
    pub takeover: Duration,
    /// How long the server must answer without a break before devices go back to it (a quarter
    /// of `takeover` by default), doubled for each time it came back and went silent again
    /// within four takeover delays, up to eight times.
    pub return_after: Duration,
}

impl FallbackTiming {
    /// `takeover`, with the default return delay.
    pub fn after(takeover: Duration) -> Self {
        Self {
            takeover,
            return_after: takeover / 4,
        }
    }

    /// How long another node is kept from leading an account a fallback holder still holds.
    pub(crate) fn yield_for(&self) -> Duration {
        self.takeover * 3
    }

    /// How long a gap in a device's heartbeats must be for the server to count it as silent.
    pub(crate) fn min_gap(&self) -> Duration {
        self.takeover / 2
    }
}

/// Why this device arbitrates without the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    /// The server did not answer for the takeover delay: it may still be running, cut off.
    Silence,
    /// The server said it was leaving and then stopped answering: it released what it held.
    Leaving,
}

/// What [`ServerWatch::tick`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Fallback(Reason),
    Back,
}

/// This device's view of the server, on its own monotonic clock in milliseconds.
#[derive(Debug, Clone)]
pub(crate) struct ServerWatch {
    timing: FallbackTiming,
    fallback: Option<(u64, Reason)>,
    last_ok: u64,
    up_since: Option<u64>,
    leaving: bool,
    returned_at: Option<u64>,
    flaps: u32,
}

impl ServerWatch {
    pub(crate) fn new(now: u64, timing: FallbackTiming) -> Self {
        Self {
            timing,
            fallback: None,
            last_ok: now,
            up_since: None,
            leaving: false,
            returned_at: None,
            flaps: 0,
        }
    }

    /// Uses `timing` from now on (the group's takeover delay changed).
    pub(crate) fn set_timing(&mut self, timing: FallbackTiming) {
        self.timing = timing;
    }

    /// The server answered a call or a probe.
    pub(crate) fn contact(&mut self, now: u64) {
        if self.fallback.is_some() {
            self.up_since.get_or_insert(now);
        } else {
            self.last_ok = self.last_ok.max(now);
            self.leaving = false;
        }
    }

    /// A probe of the server failed (only a break while in fallback matters).
    pub(crate) fn failed(&mut self) {
        self.up_since = None;
    }

    /// The server sent a verified leaving notice and a probe right after it failed.
    pub(crate) fn leaving(&mut self) {
        self.leaving = true;
        self.up_since = None;
    }

    pub(crate) fn in_fallback(&self) -> bool {
        self.fallback.is_some()
    }

    /// Whether the server answers again while this device is still in fallback.
    pub(crate) fn answering(&self) -> bool {
        self.fallback.is_some() && self.up_since.is_some()
    }

    pub(crate) fn reason(&self) -> Option<Reason> {
        self.fallback.map(|(_, r)| r)
    }

    /// How long ago the server came back, while this device is not in fallback.
    pub(crate) fn back_for(&self, now: u64) -> Option<Duration> {
        if self.fallback.is_some() {
            return None;
        }
        self.returned_at
            .map(|r| Duration::from_millis(now.saturating_sub(r)))
    }

    /// Since when this device has been in fallback.
    pub(crate) fn since(&self) -> Option<u64> {
        self.fallback.map(|(t, _)| t)
    }

    /// How long the server must answer without a break now before devices go back to it.
    pub(crate) fn return_after(&self) -> Duration {
        self.timing.return_after * 2u32.pow(self.flaps)
    }

    pub(crate) fn tick(&mut self, now: u64) -> Option<Change> {
        match self.fallback {
            None => {
                let silent =
                    now.saturating_sub(self.last_ok) >= self.timing.takeover.as_millis() as u64;
                if !silent && !self.leaving {
                    return None;
                }
                let reason = if self.leaving {
                    Reason::Leaving
                } else {
                    Reason::Silence
                };
                let recent = self.returned_at.is_some_and(|r| {
                    now.saturating_sub(r) <= 4 * self.timing.takeover.as_millis() as u64
                });
                self.flaps = if recent {
                    (self.flaps + 1).min(MAX_FLAPS)
                } else {
                    0
                };
                self.fallback = Some((now, reason));
                self.up_since = None;
                Some(Change::Fallback(reason))
            }
            Some(_) => {
                let back = self.up_since.is_some_and(|t| {
                    now.saturating_sub(t) >= self.return_after().as_millis() as u64
                });
                if !back {
                    return None;
                }
                self.fallback = None;
                self.leaving = false;
                self.up_since = None;
                self.last_ok = now;
                self.returned_at = Some(now);
                Some(Change::Back)
            }
        }
    }
}

/// The devices that may act as fallback arbiter, in the order they are tried: counting desktops,
/// then counting phones, each by key. Servers, blind nodes and nodes that do not count (revoked,
/// expired) are never candidates.
pub(crate) fn candidates(membership: &Membership) -> Vec<PublicKey> {
    let mut nodes: Vec<(NodeClass, PublicKey)> = membership
        .nodes()
        .into_iter()
        .filter(|n| n.counts && matches!(n.class, NodeClass::Desktop | NodeClass::Phone))
        .map(|n| (n.class, n.node))
        .collect();
    nodes.sort();
    nodes.into_iter().map(|(_, k)| k).collect()
}

/// Whether the group has a server node that counts.
pub(crate) fn has_server(membership: &Membership) -> bool {
    membership
        .nodes()
        .into_iter()
        .any(|n| n.counts && n.class == NodeClass::Server)
}

/// Who may lead an account in a group of devices only (question 47), from the node that wrote
/// its journal last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lead {
    /// Any node holding `lead` and state.
    Any,
    /// Only these nodes.
    Only(Vec<PublicKey>),
}

/// What [`device_lead`] knows about the last writer of an account.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Writer {
    /// The node whose attestation the newest head carries (`None`: nothing written yet).
    pub node: Option<PublicKey>,
    /// It counts in the group.
    pub counts: bool,
    /// `Some(can_run)` when the arbiter counts it alive, `None` when it does not; the whole
    /// field is `None` in [`device_lead`] when the arbiter could not be asked.
    pub alive: Option<bool>,
    /// It released its accounts with a verified going-to-sleep notice, or this node took them
    /// over from it by hand, and it has not run since.
    pub released: bool,
    /// The arbiter still records it as the holder of the account's lease: it let the lease run
    /// out instead of releasing it.
    pub holds: bool,
}

/// Who may lead an account in a group of devices only:
///
/// - nothing written yet, or written last by a node that no longer counts: any node with state;
/// - the writer runs (alive and able to run), or the arbiter cannot be asked: the writer, and
///   the account's `home` (the device that released it before it slept) to take it back;
/// - the writer is alive but cannot run (it is handing back): any node with state once it
///   released the lease; while the arbiter still records it as the holder (it is still handing
///   back, or it slept with the lease run out mid-send) only the writer and its home, so its
///   queue is never taken without a manual takeover;
/// - the writer is gone: any node with state when it released its accounts (a going-to-sleep
///   notice, or a manual takeover), else only the writer, so a device that merely lost sight of
///   another never takes its accounts by itself.
pub(crate) fn device_lead(writer: Writer, known: bool, home: Option<PublicKey>) -> Lead {
    let Some(w) = writer.node else {
        return Lead::Any;
    };
    if !writer.counts {
        return Lead::Any;
    }
    let with_home = |w: PublicKey| {
        let mut v = vec![w];
        if let Some(h) = home
            && h != w
        {
            v.push(h);
        }
        Lead::Only(v)
    };
    if !known {
        return with_home(w);
    }
    match writer.alive {
        Some(true) => with_home(w),
        Some(false) if writer.holds => with_home(w),
        Some(false) => Lead::Any,
        None if writer.released => Lead::Any,
        None => Lead::Only(vec![w]),
    }
}

#[derive(Serialize)]
struct LeavingSigned<'a> {
    v: u8,
    group: &'a str,
    server: &'a PublicKey,
    at_ms: i64,
}

/// A server's signed notice that it is shutting down gracefully, sent to the devices of its
/// group after it stopped arbitrating, so they take over at once instead of after the delay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Leaving {
    v: u8,
    pub group: String,
    pub server: PublicKey,
    pub at_ms: i64,
    signature: Signature,
}

impl Leaving {
    fn message(&self) -> Vec<u8> {
        rowboat_group::wire::encode(&LeavingSigned {
            v: self.v,
            group: &self.group,
            server: &self.server,
            at_ms: self.at_ms,
        })
    }

    pub(crate) fn sign(server: &Identity, group: &str, at_ms: i64) -> Vec<u8> {
        Self::sign_in(LEAVING_CONTEXT, server, group, at_ms)
    }

    /// A device's notice that it released every account it led and goes to sleep, in a group
    /// without a server.
    pub(crate) fn sign_asleep(device: &Identity, group: &str, at_ms: i64) -> Vec<u8> {
        Self::sign_in(ASLEEP_CONTEXT, device, group, at_ms)
    }

    fn sign_in(context: &str, signer: &Identity, group: &str, at_ms: i64) -> Vec<u8> {
        let mut n = Self {
            v: LEAVING_VERSION,
            group: group.to_owned(),
            server: signer.public(),
            at_ms,
            signature: signer.sign(context, b""),
        };
        n.signature = signer.sign(context, &n.message());
        rowboat_group::wire::encode(&n)
    }

    fn decode_checked(
        context: &str,
        bytes: &[u8],
        sender: &PublicKey,
        membership: &Membership,
        now_ms: i64,
    ) -> Option<Self> {
        if bytes.len() > MAX_LEAVING {
            return None;
        }
        let n: Self = rowboat_group::wire::decode(bytes).ok()?;
        let fresh = (n.at_ms - now_ms).abs() <= LEAVING_SKEW_MS;
        let ok = n.v == LEAVING_VERSION
            && &n.server == sender
            && n.group == membership.group().as_str()
            && fresh
            && membership.counts(&n.server)
            && n.server.verify(context, &n.message(), &n.signature).is_ok();
        ok.then_some(n)
    }

    /// Decodes and verifies a going-to-sleep notice from `sender`: well formed, signed by
    /// `sender` under its own context, for `membership`'s group, from a device (desktop or phone)
    /// that counts there, in a group with no counting server, and dated within
    /// [`LEAVING_SKEW_MS`] of `now_ms`.
    pub(crate) fn verify_asleep(
        bytes: &[u8],
        sender: &PublicKey,
        membership: &Membership,
        now_ms: i64,
    ) -> Option<Self> {
        let n = Self::decode_checked(ASLEEP_CONTEXT, bytes, sender, membership, now_ms)?;
        let device = matches!(
            membership.class_of(&n.server),
            Some(NodeClass::Desktop | NodeClass::Phone)
        );
        (device && !has_server(membership)).then_some(n)
    }

    /// Decodes and verifies a notice from `sender` (the link-authenticated peer): well formed,
    /// signed by `sender` itself, for `membership`'s group, from a node that counts there as a
    /// server, and dated within [`LEAVING_SKEW_MS`] of `now_ms`. Whether the server really left
    /// is the receiver's own probe; the notice only lets it skip the delay.
    pub(crate) fn verify(
        bytes: &[u8],
        sender: &PublicKey,
        membership: &Membership,
        now_ms: i64,
    ) -> Option<Self> {
        let n = Self::decode_checked(LEAVING_CONTEXT, bytes, sender, membership, now_ms)?;
        (membership.class_of(&n.server) == Some(NodeClass::Server)).then_some(n)
    }
}

/// Runs the leaving notice decoder over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_leaving(bytes: &[u8]) {
    let _ = rowboat_group::wire::decode::<Leaving>(bytes);
}

/// The server's memory of each device's heartbeats, on the server's clock in milliseconds: a
/// device is silent while its last heartbeat is at least the minimum gap old, or when a gap that
/// long ended within the window. A gap that began before the server started serving overlaps
/// the server's own downtime, which every device saw, so it counts only once it is the full
/// takeover delay long (only then did the devices fall back). Bounded by the group's nodes.
#[derive(Debug, Default)]
pub(crate) struct GapWatch {
    seen: HashMap<PublicKey, (Option<i64>, Option<i64>)>,
    graceful_until: Option<i64>,
    serving: Option<(i64, i64)>,
}

impl GapWatch {
    /// The server started serving at `at`; gaps that began before count from `takeover` on.
    pub(crate) fn serving_since(&mut self, at: i64, takeover: i64) {
        self.serving.get_or_insert((at, takeover));
    }

    /// The takeover delay changed (the group's record): gaps from before serving count from it.
    pub(crate) fn set_takeover(&mut self, takeover: i64) {
        if let Some((_, t)) = self.serving.as_mut() {
            *t = takeover;
        }
    }

    fn need(&self, from: i64, min_gap: i64) -> i64 {
        match self.serving {
            Some((at, takeover)) if from < at => takeover.max(min_gap),
            _ => min_gap,
        }
    }

    /// The server came back from a graceful leave at `now`: every device counts as silent until
    /// `until`, since devices took over at once on its notice.
    pub(crate) fn left_gracefully(&mut self, until: i64) {
        self.graceful_until = Some(until);
    }

    /// The latest heartbeat the server holds from `node` (`None`: never).
    pub(crate) fn observe(&mut self, node: PublicKey, last: Option<i64>, min_gap: i64) {
        let before = self.seen.get(&node).map_or(last, |e| e.0);
        let need = before.map(|b| self.need(b, min_gap));
        let entry = self.seen.entry(node).or_insert((last, None));
        if let (Some(before), Some(now), Some(need)) = (before, last, need)
            && now - before >= need
        {
            entry.1 = Some(now);
        }
        entry.0 = last;
    }

    /// Keeps only `nodes`.
    pub(crate) fn retain(&mut self, nodes: &[PublicKey]) {
        self.seen.retain(|k, _| nodes.contains(k));
    }

    pub(crate) fn silent(&self, node: &PublicKey, now: i64, min_gap: i64, window: i64) -> bool {
        if self.graceful_until.is_some_and(|t| now < t) {
            return true;
        }
        match self.seen.get(node) {
            None | Some((None, _)) => true,
            Some((Some(last), ended)) => {
                now - last >= self.need(*last, min_gap) || ended.is_some_and(|e| now - e <= window)
            }
        }
    }
}

/// What the server knows when it judges a head granted by a fallback arbiter.
#[derive(Debug, Clone)]
pub(crate) struct ServerView {
    /// This server.
    pub me: PublicKey,
    /// The holder its own lease record names for the account, and whether it is alive to it.
    pub holder: Option<(PublicKey, bool)>,
    /// The fallback arbiter and the holder of the head were both silent to it.
    pub gaps: bool,
    /// Every device of the group was silent to it.
    pub everyone: bool,
    /// The head's fence lies above the token of the lease the server's record names: a grant
    /// from before the server's latest grant is stale.
    pub newer: bool,
}

/// Whether a node follows a verified head whose fence `remote` (the grant's kind, if any)
/// stands behind, signed by `signer`, over its own head granted as `local`:
///
/// - a server's grant always;
/// - a head without a grant only over a head without one (groups without a server, or journals
///   from before grants);
/// - a fallback arbiter's grant by a node that is itself in fallback; on the server, when the
///   arbiter and the holder were silent to the server, the head's fence lies above the lease the
///   server's record names (a grant from before the server's latest one is stale), and that
///   record names no other live holder (and, when it names the server itself, every device was
///   silent: a server cut off from all of them); on a device that sees a live server (`server`
///   without a view), never, whatever its own head (none yet, or one a fallback arbiter
///   granted); and in a group without a server only over a head no server granted. Anything
///   else would let a device that claims the server is silent replace a live server's journal.
pub(crate) fn admit(
    remote: Option<GrantKind>,
    local: Option<GrantKind>,
    signer: &PublicKey,
    in_fallback: bool,
    server: Option<&ServerView>,
    server_live: bool,
) -> bool {
    match remote {
        Some(GrantKind::Server) => true,
        None => local.is_none(),
        Some(GrantKind::Fallback) => {
            if in_fallback {
                return true;
            }
            let Some(v) = server else {
                return !server_live && local != Some(GrantKind::Server);
            };
            if !v.gaps || !v.newer {
                return false;
            }
            match v.holder {
                Some((h, _)) if h == v.me => v.everyone,
                Some((h, alive)) if h != *signer => !alive,
                _ => true,
            }
        }
    }
}

/// The accounts this node yields to a fallback holder: the fence it yielded at, when, and when
/// the holder last showed that fence (a head it announced or this node judged). A yield ends
/// after three takeover delays, or once the holder has not shown its fence for `stale_ms`: a
/// holder that dropped its fallback journal stops announcing it, and keeping the yield then
/// leaves the account with nobody leading it (question 84).
#[derive(Debug, Default)]
pub(crate) struct Yields {
    held: HashMap<String, (u64, u64, u64)>,
    holders: HashMap<String, PublicKey>,
}

impl Yields {
    /// The holder of `account` showed `fence` at `now_ms`; a higher fence starts the yield again.
    pub(crate) fn see(&mut self, account: &str, fence: u64, now_ms: u64) {
        let entry = self
            .held
            .entry(account.to_owned())
            .or_insert((fence, now_ms, now_ms));
        if fence > entry.0 {
            *entry = (fence, now_ms, now_ms);
            self.holders.remove(account);
        } else if fence == entry.0 {
            entry.2 = now_ms;
        }
    }

    /// The node whose head showed the fence `account` is yielded at.
    pub(crate) fn set_holder(&mut self, account: &str, fence: u64, holder: PublicKey) {
        if self.fence(account) == Some(fence) {
            self.holders.insert(account.to_owned(), holder);
        }
    }

    /// Whether `peer`'s answer shows that it no longer holds `account` under a fallback grant
    /// newer than the server's last grant (`last_grant`): it is the holder this node yields to,
    /// and its newest head (`head`: fence and grant kind; `None` when it has none) is not one a
    /// fallback arbiter granted above `last_grant` (question 84).
    pub(crate) fn dropped(
        &self,
        account: &str,
        peer: &PublicKey,
        head: Option<(u64, Option<GrantKind>)>,
        last_grant: u64,
    ) -> bool {
        self.holders.get(account) == Some(peer)
            && !head.is_some_and(|(f, k)| k == Some(GrantKind::Fallback) && f > last_grant)
    }

    /// The fence `account` is yielded at.
    pub(crate) fn fence(&self, account: &str) -> Option<u64> {
        self.held.get(account).map(|(f, _, _)| *f)
    }

    pub(crate) fn contains(&self, account: &str) -> bool {
        self.held.contains_key(account)
    }

    /// Every yield as `(account, fence)`.
    pub(crate) fn entries(&self) -> Vec<(String, u64)> {
        self.held
            .iter()
            .map(|(a, (f, _, _))| (a.clone(), *f))
            .collect()
    }

    /// Whether the yield of `account` ran out at `now_ms`: held for `yield_ms`, or not shown for
    /// `stale_ms`.
    pub(crate) fn expired(&self, account: &str, now_ms: u64, yield_ms: u64, stale_ms: u64) -> bool {
        self.held.get(account).is_none_or(|(_, since, seen)| {
            now_ms.saturating_sub(*since) >= yield_ms || now_ms.saturating_sub(*seen) >= stale_ms
        })
    }

    pub(crate) fn end(&mut self, account: &str) {
        self.held.remove(account);
        self.holders.remove(account);
    }
}

#[cfg(test)]
mod tests;
