//! The node's whole surface for an app: every request, response and event, the errors, and the
//! checks every caller and the node run.
//!
//! The app holds only `Arc<dyn NodeApi>`, never the node itself, so a node on another device can
//! answer behind the same contract later. Every mutating call has a reserved Baton command class
//! ([`CommandClass`]); in phase 1 every call is in process. Implementations run
//! [`testing::validation`] and [`testing::seeded`].

pub mod activity;
pub mod aliases;
pub mod blind;
pub mod check;
pub mod cursor;
mod error;
mod events;
pub mod group;
mod ids;
pub mod original;
pub mod pim;
pub mod push;
pub mod request;
#[cfg(feature = "testing")]
pub mod testing;
mod types;

use async_trait::async_trait;
use bytes::Bytes;

pub use activity::{
    ACTIVITY_EVENT_BUFFER, Activity, ActivityEvent, ActivityEventStream, ActivityView,
    MAX_ACTIVITY_TTL_SECS,
};
pub use aliases::{
    AliasAddress, AliasCapabilities, AliasConnection, AliasHealth, AliasId, AliasInfo, AliasMatch,
    AliasMode, CreateAlias, Limits as AliasLimits, ReplyMode, ServiceInfo as AliasServiceInfo,
    ServiceKind,
};
pub use blind::{BlindState, BlindSyncStatus, MAX_BLIND_TICKET};
pub use error::NodeError;
pub use events::{
    Attention, CommandOutcome, EVENT_BUFFER, EventStream, GroupEvent, GroupEventStream,
    MAX_NEW_MAIL, NewMail, NodeEvent, SendOutcome,
};
pub use group::{
    AccountLeader, GroupStatus, InviteInfo, InviteKind, LinkStatus, MAX_TAKEOVER_DELAY_MS,
    MIN_TAKEOVER_DELAY_MS, MembershipStatus, NodeSummary, PairingInvite, PairingResult, PeerLink,
    PeerPath, RelayKind, RelayTicket, Revoked, ServerState, TakeoverDelay, WipeMode, Withdrawn,
};
pub use ids::{
    AccountId, CollectionId, CommandId, DraftId, EmailAddress, ItemId, MAX_ADDRESS, MailboxId,
    MessageId, ProposalId, Tag, ThreadId, is_ulid, plausible_address,
};
pub use original::{
    AttachmentFile, MAX_REMOTE_SENDERS, MAX_SOURCE_BYTES, MAX_VIEW_REMOTE_IMAGES, MessageSource,
    ORIGINAL_VIEW_CSP, OriginalFindings, OriginalImage, OriginalView, RemoteSenders, RemoteState,
};
pub use pim::{
    CalendarEvent, CollectionKind, CollectionSummary, ContactCandidate, ContactCard, EventProposal,
    InvitationAnswer, ObjectPage, ObjectQuery, ObjectRef, PimKind, PimSetup, ProposalTime,
    PutObject, RawObject, TimeRange,
};
pub use push::{
    MailboxMute, NotifyRules, PushDevice, PushEvent, PushEventStream, PushNotification,
    PushPlatform, PushRegistrationRequest, QuietHours,
};
pub use request::{CommandClass, Request, decode_request, encode_request};
pub use rowboat_discover::{AuthHint, Candidate, Source, UsernameForm};
pub use rowboat_keystore::Secret;
pub use types::*;

/// The node, as an app sees it.
///
/// Guarantees of every implementation (checked by the suites in [`testing`]):
///
/// - Every request is checked with [`check`] first; a broken rule is
///   [`NodeError::InvalidInput`] and changes nothing. Unknown accounts, threads, messages, drafts
///   and commands are [`NodeError::NotFound`].
/// - Errors and events carry kinds, ids and counts only; secrets are never returned, logged or
///   put into an event or error.
/// - Lists are newest first with stable paging: following `next` gives every row once while
///   nothing changes. At most [`MAX_PAGE`] rows per page.
/// - Mutating calls queue commands for the provider and return at once; their effect shows in
///   reads immediately (pending changes) and settles with [`NodeEvent::CommandSettled`]. A target
///   the node does not know is reported in [`Queued::skipped`], never an error for the call.
/// - Calls may run concurrently from several tasks.
#[async_trait]
pub trait NodeApi: Send + Sync {
    /// The node's identity, profile and data sizes.
    async fn node_info(&self) -> Result<NodeInfo, NodeError>;

    /// Candidate servers for `address`. No credential is used and nothing is stored.
    async fn discover(&self, address: &EmailAddress) -> Result<Vec<Candidate>, NodeError>;

    /// Signs in to IMAP and SMTP with `secret`, then stores the account and its sealed password
    /// and starts syncing. Nothing is stored when either sign-in fails.
    async fn add_account(
        &self,
        setup: AccountSetup,
        secret: Secret,
    ) -> Result<AccountId, NodeError>;

    /// Signs in with `secret` first, then replaces the stored password.
    async fn update_password(&self, account: &AccountId, secret: Secret) -> Result<(), NodeError>;

    /// Changes the display name, pausing, skipped mailboxes or the archive mailbox.
    async fn update_account(
        &self,
        account: &AccountId,
        patch: AccountPatch,
    ) -> Result<(), NodeError>;

    /// Removes the account, its password, its journal and its mail; finishes after a crash on
    /// the next start.
    async fn remove_account(&self, account: &AccountId) -> Result<(), NodeError>;

    /// Every account, by address.
    async fn list_accounts(&self) -> Result<Vec<AccountInfo>, NodeError>;

    /// Asks one account's worker, or every worker, to run now. Calls are coalesced.
    async fn sync_now(&self, account: Option<&AccountId>) -> Result<(), NodeError>;

    /// The account's mailboxes by path.
    async fn list_mailboxes(&self, account: &AccountId) -> Result<Vec<MailboxInfo>, NodeError>;

    /// Threads of a scope, newest first.
    async fn list_threads(&self, query: ListQuery) -> Result<Page<ThreadSummary>, NodeError>;

    /// One thread with its messages and reply tree.
    async fn get_thread(
        &self,
        account: &AccountId,
        thread: ThreadId,
    ) -> Result<ThreadDetail, NodeError>;

    /// Messages of a scope, newest first.
    async fn list_messages(&self, query: ListQuery) -> Result<Page<Envelope>, NodeError>;

    /// One message.
    async fn get_message(
        &self,
        account: &AccountId,
        message: &MessageId,
    ) -> Result<MessageDetail, NodeError>;

    /// The original bytes, checked against the message id, for the app to render through its
    /// content pipeline; [`NodeError::Unavailable`] when they are gone.
    async fn message_raw(
        &self,
        account: &AccountId,
        message: &MessageId,
    ) -> Result<Bytes, NodeError>;

    /// The message as its sender laid it out (NODE.md, "Original view and Rinse"): the content
    /// pipeline renders the original bytes in its strictest mode (no script, no active content,
    /// no remote URL, images re-encoded) and the node checks the result whatever produced it.
    /// Remote images are requested only when the message has exactly one `From` address that
    /// the person allowed ([`NodeApi::set_remote_content`]) and the message is neither junk nor
    /// suspicious; otherwise nothing leaves the node, and [`OriginalView::remote`] says why.
    /// They go through the node's fetcher (public addresses only, no cookies, no identifying
    /// headers, at most [`MAX_VIEW_REMOTE_IMAGES`]) and back into the pipeline, never to the app
    /// as fetched. Views are cached per message and consent in a bounded cache. Errors:
    /// [`NodeError::NotFound`], [`NodeError::Unavailable`] when the bytes are gone (a refetch is
    /// queued as for [`NodeApi::message_raw`]) or the pipeline cannot run,
    /// [`NodeError::Busy`] when it ran out of time, [`NodeError::Unsupported`] when it refused
    /// the message (too large, malformed, broke a limit).
    async fn original_view(
        &self,
        account: &AccountId,
        message: &MessageId,
    ) -> Result<OriginalView, NodeError>;

    /// The start of the raw source, at most [`MAX_SOURCE_BYTES`], for showing as plain text;
    /// errors as [`NodeApi::message_raw`].
    async fn message_source(
        &self,
        account: &AccountId,
        message: &MessageId,
    ) -> Result<MessageSource, NodeError>;

    /// One attachment (a part id of [`MessageDetail::attachments`]) transfer-decoded by the
    /// content pipeline and checked; never decoded in the node process.
    /// [`NodeError::NotFound`] for a part that is not a leaf of the message; other errors as
    /// [`NodeApi::original_view`].
    async fn attachment(
        &self,
        account: &AccountId,
        message: &MessageId,
        part: u32,
    ) -> Result<AttachmentFile, NodeError>;

    /// The senders whose messages may load remote content, as every node of the group applies
    /// them (nobody until a device allowed someone).
    async fn remote_content(&self) -> Result<RemoteSenders, NodeError>;

    /// Allows or stops remote content for `sender` (an address, or a domain with its
    /// subdomains; trimmed and lowercased) for every node of the group: signed by this node and
    /// spread to the others. Returns the new list. [`NodeError::InvalidInput`] for a malformed
    /// entry or past [`MAX_REMOTE_SENDERS`]; only a device may write it
    /// ([`NodeError::Forbidden`] on a server).
    async fn set_remote_content(
        &self,
        sender: &str,
        allowed: bool,
    ) -> Result<RemoteSenders, NodeError>;

    /// Marks read or unread.
    async fn set_read(&self, targets: Targets, read: bool) -> Result<Queued, NodeError>;

    /// Flags or unflags.
    async fn set_flagged(&self, targets: Targets, flagged: bool) -> Result<Queued, NodeError>;

    /// Moves to a mailbox of the same account.
    async fn move_to(&self, targets: Targets, mailbox: &MailboxId) -> Result<Queued, NodeError>;

    /// Moves to each account's archive mailbox; [`NodeError::NoArchive`] when an account has
    /// none.
    async fn archive(&self, targets: Targets) -> Result<Queued, NodeError>;

    /// Moves to the trash, or deletes for good with `permanent`.
    async fn delete(&self, targets: Targets, permanent: bool) -> Result<Queued, NodeError>;

    /// Saves a draft (new when `id` is `None`) under a new revision; at most [`MAX_DRAFTS`] live
    /// drafts per account (`QuotaFull`). The account's owner keeps it and every node that reads
    /// the account sees it; a save made while the owner is out of reach shows here at once and
    /// reaches the owner when it can. `Busy` while the draft waits behind a send, `NotFound` once
    /// it was deleted or sent (a save never brings it back; save under a new id). The owner
    /// refuses the same saves when this node had not heard yet: the save then goes from this
    /// node too.
    async fn save_draft(&self, draft: Draft) -> Result<DraftId, NodeError>;

    /// Every draft of the accounts this node reads, newest first, with this node's saves not yet
    /// at the owner.
    async fn list_drafts(&self) -> Result<Vec<DraftSummary>, NodeError>;

    /// One draft at its newest revision this node knows.
    async fn get_draft(&self, id: &DraftId) -> Result<Draft, NodeError>;

    /// Deletes a draft on every node; `true` when one was there.
    async fn delete_draft(&self, id: &DraftId) -> Result<bool, NodeError>;

    /// Queues the draft for sending after the undo window and deletes it as a draft.
    async fn send(&self, draft: Draft) -> Result<SendQueued, NodeError>;

    /// Cancels a send inside its undo window and brings it back as a draft;
    /// [`NodeError::AlreadyStarted`] once it may have left. On a node that does not lead the
    /// account this only asks the owner: the draft stays hidden until the owner answers, and
    /// `NodeEvent::CommandSettled { outcome: Cancelled }` with the draft's return come only once
    /// it cancelled the send; when it had started, the send's own outcome follows instead.
    async fn cancel_send(&self, account: &AccountId, command: &CommandId) -> Result<(), NodeError>;

    /// Sends waiting in the queue.
    async fn outbox(&self) -> Result<Vec<OutboxItem>, NodeError>;

    /// Commands this node issued for accounts another node leads that wait for that node (app
    /// question 76), oldest first: sends among them, and since when each waits on the group's
    /// blind sync instance (`parked_at`), where the account's next owner runs it once even
    /// while this device is away. A command leaves the list once the owner's answer settled it
    /// or it expired. [`NodeError::Unavailable`] on an implementation without commands through
    /// an owner.
    async fn outbox_holds(&self) -> Result<Vec<OutboxHold>, NodeError> {
        Err(NodeError::Unavailable)
    }

    /// Full-text search over one or every account, best first within an account and newest
    /// first across accounts.
    async fn search(&self, query: SearchQuery) -> Result<Vec<Envelope>, NodeError>;

    /// Known correspondents starting with `prefix`, at most `limit` (1 to [`MAX_SUGGESTIONS`]).
    async fn suggest_addresses(
        &self,
        prefix: &str,
        limit: u32,
    ) -> Result<Vec<AddressSuggestion>, NodeError>;

    /// Whether the account has mailed `address`: a `To` or `Cc` of a message in its Sent
    /// mailbox. Mail it only received never counts.
    async fn knows_address(
        &self,
        account: &AccountId,
        address: &EmailAddress,
    ) -> Result<bool, NodeError>;

    /// Makes a device invite: a QR code a new desktop or phone scans to join this node's group,
    /// valid 10 minutes, usable once. When a device answers it, [`GroupEvent::PairingCheck`] asks
    /// the person to compare fingerprints and [`NodeApi::confirm_pairing`] answers. Needs a node
    /// that holds the member key ([`NodeError::Forbidden`] otherwise) and the network
    /// ([`NodeError::PeerUnreachable`] without one). When the group uses a blind sync instance,
    /// the invite also carries a short code ([`PairingInvite::short_code`], no address) a new
    /// device types instead of scanning: one attempt per code, a wrong one uses it up.
    async fn create_invite(&self) -> Result<PairingInvite, NodeError>;

    /// Withdraws an invite this node made; [`NodeError::NotFound`] when it is not pending.
    async fn cancel_invite(&self, invite: &str) -> Result<(), NodeError>;

    /// What `code` (with `address` for a typed short code) is, without dialing anything:
    /// [`NodeError::InvalidInput`] when it does not decode, [`NodeError::PairingExpired`] for a
    /// QR invite whose expiry passed by this node's clock.
    async fn inspect_invite(
        &self,
        code: &str,
        address: Option<&str>,
    ) -> Result<InviteInfo, NodeError>;

    /// Pairs with a scanned QR payload, with a typed short code and the pairing address shown
    /// next to it, or with a device invite's short code typed alone (it reaches the inviter
    /// through the blind sync instance this node is configured with and brings the QR payload,
    /// which then pairs as scanned). A device invite makes this node join the inviter's group (only a node with no
    /// accounts and no other nodes may: [`NodeError::Busy`] otherwise), after which
    /// [`PairingResult::restart_required`] is set and the data this node kept for its old group
    /// is deleted. A server invite makes this node adopt the server into its group, granting it
    /// every account this node's member created, after the person confirms the fingerprint.
    ///
    /// Failures: [`NodeError::PairingExpired`] (a QR invite past its expiry, nothing dialed),
    /// [`NodeError::PairingCodeRejected`] (a wrong, used, withdrawn or expired code),
    /// [`NodeError::PairingRefused`] (the other side said no), [`NodeError::PeerUnreachable`],
    /// [`NodeError::Forbidden`] (adopting a server needs the member key).
    async fn accept_invite(
        &self,
        code: &str,
        address: Option<&str>,
    ) -> Result<PairingResult, NodeError>;

    /// Adopts a server like [`NodeApi::accept_invite`], granting it `read` and `lead` on exactly
    /// `accounts` (at most [`group::MAX_GRANTS`], each created by this node's member, else
    /// [`NodeError::NotFound`]) and on the group's storage. A device invite is
    /// [`NodeError::InvalidInput`] and dials nothing.
    async fn adopt_server(
        &self,
        code: &str,
        address: Option<&str>,
        accounts: &[AccountId],
    ) -> Result<PairingResult, NodeError>;

    /// Lets the server `server` lead `accounts` too (question 65): grants `read` and `lead` and
    /// shares their keys. Accounts it already may lead are skipped. [`NodeError::NotFound`] for a
    /// node that is not a counting server of this member or an account this member did not
    /// create; [`NodeError::Forbidden`] without the member key.
    async fn grant_to_server(&self, server: &str, accounts: &[AccountId]) -> Result<(), NodeError>;

    /// Takes `accounts` back from the server `server` onto this device (app question 3): a
    /// cooperative handover, then the server's grant on each account is removed and the
    /// account's keys move to a new epoch the server cannot open. This device takes over every
    /// account the server still leads, with the server's newest state (journal head, queued
    /// sends, credentials, cursors), so no mail is fetched again and no queued send runs twice;
    /// it waits a bounded time for that (sixteen heartbeats) and answers [`NodeError::Busy`],
    /// changing nothing, when it could not (it cannot run now, the server did not answer, or
    /// the handover did not finish). Accounts the server may not read are skipped. The server
    /// then stops leading them and drops its copy. At most [`group::MAX_GRANTS`] accounts
    /// ([`NodeError::InvalidInput`]); [`NodeError::NotFound`] for a node that is not a counting
    /// server of this member or an account this member did not create; [`NodeError::Forbidden`]
    /// without the member key.
    async fn withdraw_from_server(
        &self,
        server: &str,
        accounts: &[AccountId],
    ) -> Result<Withdrawn, NodeError>;

    /// In a group of devices only, takes over by hand every account the device `node_id` wrote
    /// last, for "that device is gone" after it vanished without going to sleep properly (a
    /// crash, a lost laptop). Until then the other devices never lead its accounts by
    /// themselves. This device leads them from the newest state the vanished device offered; its
    /// queued commands that cannot be repeated (sends) are reported uncertain instead of run
    /// again, since the vanished device may have run them. Returns the accounts taken over
    /// (possibly none). [`NodeError::Forbidden`] when this node is not a counting desktop or phone
    /// or the group has a server (whose devices take over by themselves);
    /// [`NodeError::InvalidInput`] for this node itself or a malformed id;
    /// [`NodeError::NotFound`] when `node_id` is not a counting desktop or phone of the group;
    /// [`NodeError::Busy`] when this node cannot run now, has no arbiter yet, or `node_id` still
    /// runs (the group's arbiter counts it alive, or it arbitrates and answers).
    async fn take_over_from(&self, node_id: &str) -> Result<Vec<AccountId>, NodeError>;

    /// The person's answer to a [`GroupEvent::PairingCheck`] that asked for confirmation:
    /// whether both screens show the same fingerprint. [`NodeError::NotFound`] when nothing
    /// waits for that answer.
    async fn confirm_pairing(&self, pairing: &str, matches: bool) -> Result<(), NodeError>;

    /// Every node the group ever certified, this one included, sorted by node id.
    async fn list_nodes(&self) -> Result<Vec<NodeSummary>, NodeError>;

    /// Names a node on this node only (display, never trusted; [`group::node_label`]); `None`
    /// goes back to the label it gave when it paired. Naming this node also changes the label it
    /// gives in later pairings. [`NodeError::NotFound`] for a node the group never certified.
    async fn rename_node(&self, node_id: &str, label: Option<&str>) -> Result<(), NodeError>;

    /// Revokes a node for good and rotates the keys of everything it could read. With `wipe`,
    /// also places a signed wipe command for it (GROUP.md, "Lost devices"): kept by every node of
    /// the group, the server included, and sent with every revocation notice the node asks for,
    /// so the device erases with that mode the next time it reaches any of them; it checks the
    /// command against its own log and wipes only when it verifies. Refuses this node itself
    /// ([`NodeError::InvalidInput`]); [`NodeError::NotFound`] for a node the group never
    /// certified, [`NodeError::Forbidden`] when this node may not revoke it or, with `wipe`, may
    /// not wipe it (its member must be an owner or admin), and then nothing is revoked.
    async fn revoke_node(
        &self,
        node_id: &str,
        wipe: Option<WipeMode>,
    ) -> Result<Revoked, NodeError>;

    /// Whether this node's membership is confirmed and whether it is locked: after the configured
    /// silence (14 days by default on devices, question 53) without a verified contact with its
    /// group, reads and commands fail with [`NodeError::MembershipLocked`] until a valid head
    /// arrives. Always answers, locked or not.
    async fn membership_status(&self) -> Result<MembershipStatus, NodeError>;

    /// Sets the self-lock's silence limit in milliseconds, `0` for off, kept in the node's own
    /// state and in force at once (question 53). `InvalidInput` outside one to 365 days;
    /// `MembershipLocked` while locked; `Forbidden` when it would raise the limit or turn it off
    /// and this node had no verified contact with its group within the last day (lowering it is
    /// always allowed). A cap given to the node at build time still lowers what is set here.
    async fn set_self_lock(&self, limit_ms: u64) -> Result<(), NodeError>;

    /// Whether the group's server answers and which node leads each account this node reads.
    /// Asks the arbiter for each account, so it may take up to its timeout when the arbiter is
    /// silent.
    async fn group_status(&self) -> Result<GroupStatus, NodeError>;

    /// How this node is connected (NODE.md, "Relays"): the relay it keeps its home connection to
    /// (the group's own server's first, else Peleda's fleet relay its group hashes to), whether it
    /// is connected, the relay ticket (none, no entitlement, valid until, expired, refused) and,
    /// for every other counting node of the group, whether traffic flows directly, through a
    /// relay or not at all right now. Answers at once from the node's state, locked or not; a
    /// node without a network reports no relay and idle peers.
    async fn link_status(&self) -> Result<LinkStatus, NodeError>;

    /// The group's blind sync (docs/BLIND.md): the configured instance's state and usage.
    /// [`BlindState::Off`] when the node has no instance or the group's log does not certify it;
    /// asks the instance for its usage otherwise ([`BlindState::Unreachable`] when it does not
    /// answer), renews its certificate within 30 days of the expiry on a device of the member
    /// who certified it ([`BlindState::Suspended`] once expired), and sends a revoked instance
    /// the log again until it confirms ([`BlindState::Revoking`], then [`BlindState::Gone`]).
    async fn blind_sync_status(&self) -> Result<BlindSyncStatus, NodeError> {
        Err(NodeError::Unavailable)
    }

    /// Turns blind sync on for the group with the node's configured instance: the instance's
    /// blind node certificate is appended to the group's log (signed by this device's member
    /// key; [`NodeError::Forbidden`] on a node without one), the group is enrolled with
    /// `ticket` (at most [`MAX_BLIND_TICKET`] bytes, needed on Peleda's instance) and the
    /// instance's copy of the log brought up to date. Idempotent. [`NodeError::Unavailable`]
    /// without a configured instance, [`NodeError::PeerUnreachable`] when it does not answer,
    /// [`NodeError::QuotaFull`] or [`NodeError::Forbidden`] when it refuses.
    async fn enable_blind_sync(&self, ticket: Option<&[u8]>) -> Result<BlindSyncStatus, NodeError> {
        let _ = ticket;
        Err(NodeError::Unavailable)
    }

    /// Turns blind sync off: revokes the instance in the group's log and tells it, so it deletes
    /// everything it holds for the group at once and never takes the group again. Idempotent.
    /// [`BlindState::Gone`] once the instance confirmed, [`BlindState::Revoking`] when it could
    /// not be told now (status calls keep telling it).
    async fn disable_blind_sync(&self) -> Result<BlindSyncStatus, NodeError> {
        Err(NodeError::Unavailable)
    }

    /// The group's takeover delay and the one this node uses now (GROUP.md, "When the server is
    /// silent").
    async fn takeover_delay(&self) -> Result<TakeoverDelay, NodeError>;

    /// Sets how long the group's server must be silent before the devices take its accounts
    /// over, for every node of the group, the server included: signed by this node and spread
    /// to the others, which use it from their next watch round (a phone waits twice as long).
    /// [`NodeError::InvalidInput`] below [`MIN_TAKEOVER_DELAY_MS`] (a second in the test
    /// profile) or above [`MAX_TAKEOVER_DELAY_MS`]; only a device may set it
    /// ([`NodeError::Forbidden`] on a server).
    async fn set_takeover_delay(&self, delay_ms: u64) -> Result<(), NodeError>;

    /// The person's notification rules, as every node of the group applies them (the defaults
    /// until a device wrote some).
    async fn notify_rules(&self) -> Result<NotifyRules, NodeError>;

    /// Replaces the person's notification rules for every node of the group: normalized, checked
    /// ([`push::checked_rules`]), signed by this node and spread to the others. Only a device may
    /// write them ([`NodeError::Forbidden`] on a server).
    async fn set_notify_rules(&self, rules: NotifyRules) -> Result<(), NodeError>;

    /// Registers this device for push (replacing its earlier registration): the node keeps the
    /// device's push key, signs the registration into the group, and every node that leads an
    /// account delivers to it from then on. [`NodeError::InvalidInput`] when the token breaks its
    /// platform's form.
    async fn register_push(
        &self,
        registration: PushRegistrationRequest,
    ) -> Result<PushDevice, NodeError>;

    /// Withdraws this device's push registration from the group; `false` when it had none.
    async fn unregister_push(&self) -> Result<bool, NodeError>;

    /// The devices of the group registered for push, whose nodes still count.
    async fn push_devices(&self) -> Result<Vec<PushDevice>, NodeError>;

    /// This device's push secret key, for the platform's notification extension that opens
    /// pushes while the app is not running; [`NodeError::NotFound`] before [`NodeApi::register_push`].
    async fn push_secret(&self) -> Result<Secret, NodeError>;

    /// Opens a sealed notification addressed to this device: the account, message, category,
    /// the sender's display text when the policy shows it, never a subject or body.
    /// [`NodeError::InvalidInput`] for anything that does not open with this device's key.
    async fn open_notification(&self, sealed: &[u8]) -> Result<PushNotification, NodeError>;

    /// Hands the node a push gateway challenge this device received (a push payload whose first
    /// byte is `0x02`, at most [`push::MAX_GATEWAY_CHALLENGE`] bytes): the node confirms it with
    /// the gateway and publishes a capability in this device's push registration, so the
    /// group's nodes without push services of their own can reach it through the gateway.
    /// [`NodeError::Unsupported`] when the node has no gateway, [`NodeError::NotFound`] before
    /// [`NodeApi::register_push`], [`NodeError::InvalidInput`] for anything that is not a
    /// challenge, [`NodeError::ServerRefused`] when the gateway refuses the code (expired or for
    /// another target), [`NodeError::Throttled`] or [`NodeError::PeerUnreachable`] when it is
    /// busy or unreachable. Idempotent per challenge: a second call publishes a fresh capability.
    async fn push_gateway_challenge(&self, payload: &[u8]) -> Result<(), NodeError>;

    /// Publishes what this device shows to the group's other desktops and phones ("Continue on
    /// another device", GROUP.md): stamped with this node's clock and sealed to each receiving
    /// node, sent once over the link to every one that answers within a short limit, never queued
    /// or retried, never logged. Returns how many devices took it: `0` when publishing is off
    /// ([`NodeApi::set_activity_publishing`], nothing is sent then), when this node is a server or
    /// when no device answered. The ids are not checked against this node's replica (receivers
    /// check them against theirs). [`NodeError::InvalidInput`] when the activity breaks
    /// [`activity::check`]; [`NodeError::MembershipLocked`] while locked.
    async fn publish_activity(&self, activity: Activity) -> Result<u32, NodeError>;

    /// Turns publishing of this device's activity on or off, kept in the node's own state across
    /// restarts (on by default). Turning it off while an activity is live here sends its end to
    /// the devices first, so they drop the offer.
    async fn set_activity_publishing(&self, on: bool) -> Result<(), NodeError>;

    /// Whether this device publishes its activity.
    async fn activity_publishing(&self) -> Result<bool, NodeError>;

    /// The alias services this node can reach, sorted by kind (docs/ALIASES.md).
    async fn alias_services(&self) -> Result<Vec<AliasServiceInfo>, NodeError>;

    /// Connects an alias service to `account` (the account its aliases forward to) with the
    /// person's credential: checks it with the service first ([`NodeError::AuthFailed`] when
    /// refused, and then nothing is stored), seals it like the account's mail password, reads the
    /// aliases and keeps them. Connecting again replaces the credential. The credential and the
    /// aliases move with the account's lease; only the account's leader calls the service, so
    /// another node answers [`NodeError::Unavailable`]. [`NodeError::NotFound`] for an unknown
    /// account or service.
    async fn connect_alias_service(
        &self,
        account: &AccountId,
        service: &ServiceKind,
        credential: Secret,
    ) -> Result<AliasConnection, NodeError>;

    /// Forgets the service's credential and aliases for `account` (the aliases stay at the
    /// service); `false` when it was not connected.
    async fn disconnect_alias_service(
        &self,
        account: &AccountId,
        service: &ServiceKind,
    ) -> Result<bool, NodeError>;

    /// The connected services of one account or of every account, by account then kind.
    async fn alias_connections(
        &self,
        account: Option<&AccountId>,
    ) -> Result<Vec<AliasConnection>, NodeError>;

    /// Reads the account's aliases from the service again and replaces what the node keeps
    /// (a service that cannot list keeps the aliases made through this node). Every answer is
    /// checked: a malformed one is [`NodeError::ServerRefused`] and changes nothing.
    async fn refresh_aliases(
        &self,
        account: &AccountId,
        service: &ServiceKind,
    ) -> Result<AliasConnection, NodeError>;

    /// The aliases the node keeps for `account`, of one service or all, sorted by address.
    async fn list_aliases(
        &self,
        account: &AccountId,
        service: Option<&ServiceKind>,
    ) -> Result<Vec<AliasInfo>, NodeError>;

    /// Creates an alias at the service and keeps it. [`NodeError::Unsupported`] for a mode or a
    /// note the service lacks, [`NodeError::QuotaFull`] past the plan,
    /// [`NodeError::AddressTaken`] for a custom address in use, [`NodeError::InvalidInput`] for
    /// a request breaking [`check::alias_request`] or the service's domains.
    async fn create_alias(
        &self,
        account: &AccountId,
        service: &ServiceKind,
        request: CreateAlias,
    ) -> Result<AliasInfo, NodeError>;

    /// Turns forwarding of an alias on or off at the service.
    async fn set_alias_enabled(
        &self,
        account: &AccountId,
        service: &ServiceKind,
        alias: &AliasId,
        enabled: bool,
    ) -> Result<AliasInfo, NodeError>;

    /// Deletes an alias at the service for good; `false` when neither the node nor the service
    /// knew it.
    async fn delete_alias(
        &self,
        account: &AccountId,
        service: &ServiceKind,
        alias: &AliasId,
    ) -> Result<bool, NodeError>;

    /// The address to write to so that mail to `recipient` goes out from `alias`: `recipient`
    /// itself when it is a reverse address of the service the node can account for (handed out
    /// for this alias, or the `From` of a forward through it), [`NodeError::InvalidInput`] for
    /// any other address in the service's reverse form or for a known alias of the account, else
    /// the service's reverse address for it ([`ReplyMode::ReverseLookup`] services only;
    /// [`NodeError::Unsupported`] otherwise or without the plan's replies). Never logged.
    async fn alias_reply_address(
        &self,
        account: &AccountId,
        service: &ServiceKind,
        alias: &AliasId,
        recipient: &EmailAddress,
    ) -> Result<EmailAddress, NodeError>;

    /// Sends `draft` from the alias, as [`NodeApi::send`] does, after checking that it can only
    /// leave through the service: the alias is enabled and of the draft's account, the service
    /// and plan allow replies ([`NodeError::Unsupported`]), the account's address is one of the
    /// alias's mailboxes when the service names them, and every recipient (`to`, `cc`, `bcc`) is
    /// a reverse address of the service the node can account for, never a known alias
    /// ([`NodeError::InvalidInput`] otherwise, so the person's own address never reaches a
    /// correspondent directly). Only on the account's
    /// leader ([`NodeError::Unavailable`] elsewhere).
    async fn send_from_alias(
        &self,
        draft: Draft,
        service: &ServiceKind,
        alias: &AliasId,
    ) -> Result<SendQueued, NodeError>;

    /// Sets where the account's calendars and contacts are (docs/PIM.md), or stops syncing them
    /// with `None`. With a setup, signs in first with `secret` (the setup's own password) or,
    /// without one, the account's password, and lists the collections; nothing is stored when
    /// that fails ([`NodeError::AuthFailed`], [`NodeError::ServerUnreachable`],
    /// [`NodeError::TlsFailed`]). The setup and its sealed password move with the account's
    /// lease; only the account's leader stores them ([`NodeError::Unavailable`] elsewhere).
    /// [`NodeError::Unsupported`] for a kind that needs OAuth, [`NodeError::InvalidInput`] for a
    /// setup breaking [`pim::check_setup`].
    async fn set_calendars(
        &self,
        account: &AccountId,
        setup: Option<PimSetup>,
        secret: Option<Secret>,
    ) -> Result<(), NodeError>;

    /// The account's calendars and address books by name, as this node's replica holds them.
    async fn list_collections(
        &self,
        account: &AccountId,
    ) -> Result<Vec<CollectionSummary>, NodeError>;

    /// Events and tasks of a calendar by item id; [`NodeError::NotFound`] for a collection that
    /// is not a calendar of the account.
    async fn list_events(&self, query: ObjectQuery)
    -> Result<ObjectPage<CalendarEvent>, NodeError>;

    /// Contact cards of an address book by item id; [`NodeError::NotFound`] for a collection
    /// that is not an address book of the account.
    async fn list_contacts(&self, query: ObjectQuery)
    -> Result<ObjectPage<ContactCard>, NodeError>;

    /// The original bytes of an object; [`NodeError::Unavailable`] when this node lacks them.
    async fn object_raw(&self, object: &ObjectRef) -> Result<RawObject, NodeError>;

    /// Queues a create or a replace of a whole object through the account's owner
    /// ([`CommandClass::PimWrite`]): an iCalendar object for a calendar, a vCard for an address
    /// book, checked with [`pim::check_object`] ([`NodeError::InvalidInput`]); the outcome
    /// settles with [`NodeEvent::CommandSettled`] (a changed version is a conflict).
    async fn put_object(
        &self,
        write: PutObject,
        object: bytes::Bytes,
    ) -> Result<CommandId, NodeError>;

    /// Queues the deletion of an object through the owner, only while its version is still
    /// `if_version` when given.
    async fn delete_object(
        &self,
        object: &ObjectRef,
        if_version: Option<String>,
        notify: bool,
    ) -> Result<CommandId, NodeError>;

    /// Answers an invitation held in a calendar through the owner ([`CommandClass::PimRespond`]):
    /// the server tells the organizer where it schedules, otherwise the owner mails an iTIP
    /// `REPLY` from the account.
    async fn respond_event(
        &self,
        object: &ObjectRef,
        answer: InvitationAnswer,
        comment: Option<String>,
    ) -> Result<CommandId, NodeError>;

    /// Answers an invitation that came by mail: the calendar part is decoded by the content
    /// pipeline (never parsed in the node's process), kept as a blob and answered by the owner
    /// with an iTIP `REPLY` mailed from the account's address to the organizer
    /// ([`CommandClass::PimRespond`]). [`NodeError::NotFound`] for a message without an
    /// invitation (`METHOD:REQUEST`).
    async fn respond_invitation(
        &self,
        account: &AccountId,
        message: &MessageId,
        answer: InvitationAnswer,
        comment: Option<String>,
    ) -> Result<CommandId, NodeError>;

    /// Events the node found in the mail of one account or every account, newest message first,
    /// leaving out dismissed ones and those a calendar already holds by `UID`. Proposals come
    /// only from messages whose sender the account's own receiver authenticated; nothing is ever
    /// added on its own.
    async fn event_proposals(
        &self,
        account: Option<&AccountId>,
    ) -> Result<Vec<EventProposal>, NodeError>;

    /// Adds a proposal to a calendar of its account as the node found it (the caller passes only
    /// the id; to change it first, use [`NodeApi::put_object`]): composes the event and queues it
    /// through the owner. [`NodeError::NotFound`] for a proposal this node did not find in that
    /// account's mail or a collection that is not a calendar of it; adding it again while the
    /// first add is pending or done is answered with the same command.
    async fn accept_event_proposal(
        &self,
        account: &AccountId,
        proposal: &ProposalId,
        calendar: &CollectionId,
    ) -> Result<CommandId, NodeError>;

    /// Hides a proposal on this device; `false` when it was not known.
    async fn dismiss_event_proposal(
        &self,
        account: &AccountId,
        proposal: &ProposalId,
    ) -> Result<bool, NodeError>;

    /// Addresses of the account's correspondents the node thinks belong to one person, leaving
    /// out dismissed ones and those already together on one card.
    async fn contact_candidates(
        &self,
        account: &AccountId,
    ) -> Result<Vec<ContactCandidate>, NodeError>;

    /// Keeps a candidate as one new contact card in an address book of its account, composed by
    /// the node from what it found, queued through the owner. [`NodeError::NotFound`] for a key
    /// the node does not offer now or a collection that is not an address book of the account.
    async fn accept_contact_candidate(
        &self,
        account: &AccountId,
        key: &str,
        address_book: &CollectionId,
    ) -> Result<CommandId, NodeError>;

    /// Hides a candidate on this device until the rules change; `false` when it was not known.
    async fn dismiss_contact_candidate(
        &self,
        account: &AccountId,
        key: &str,
    ) -> Result<bool, NodeError>;

    /// Activities from the group's other devices that passed every check on receipt (the sender
    /// counts in the group log, not expired by this node's clock, every id in this node's replica
    /// for an account it reads), bounded by [`ACTIVITY_EVENT_BUFFER`]. Anything else is dropped
    /// silently.
    fn activity_events(&self) -> ActivityEventStream;

    /// Sealed notifications delivered to this device over the link, bounded like
    /// [`NodeApi::events`].
    fn push_events(&self) -> PushEventStream;

    /// A new subscription to the node's events, buffering at most [`EVENT_BUFFER`].
    fn events(&self) -> EventStream;

    /// A new subscription to the group's events (pairing checks, nodes changed, this node
    /// revoked), buffering at most [`EVENT_BUFFER`].
    fn group_events(&self) -> GroupEventStream;
}

#[cfg(test)]
mod tests;
