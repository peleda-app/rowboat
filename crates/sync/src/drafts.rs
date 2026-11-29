//! Drafts kept by an account's owner and read by every node of the account (GROUP.md, "Drafts
//! through the owner").
//!
//! A draft is a [`DraftEntry`] in the owner's control store at `{DRAFTS}/{account}/{id}`: its
//! revision, whether it waits behind a send, and the hash of its body, a `rowboat_api::Draft`
//! sealed under the account resource's data key. The bodies sit in every node's control store at
//! `{DRAFT_BYTES}/{account}/{hash}` and travel between nodes over `baton-fetch` like blobs. The
//! index moves with the account's state to the next holder; readers ask the owner for it and keep
//! a copy. A save on a node that does not lead the account is a `mail-draft` command
//! ([`crate::commands::RemoteRequest::DraftSave`]) and stays in `{DRAFT_LOCAL}/{id}` until the
//! owner's index carries its revision. The owner keeps the newest revision of each draft and a
//! tombstone for a deleted one for [`TOMBSTONE_TTL_MS`] by its own clock, so no late save brings
//! it back: an older one is stale and a newer one is refused (a save after a delete needs a new
//! id). A draft waiting behind a send takes no save until the send settles, only that send's
//! restore (the same body, `sending` cleared) or a tombstone.

use serde::{Deserialize, Serialize};
use skein_core::{AccountId, BlobHash};

use rowboat_api::{Draft, check};
use rowboat_group::{Membership, account_resource};

use crate::SyncError;

/// The index tree: `{DRAFTS}/{account}/{id}`; moves with the account's state.
pub const DRAFTS: &str = "rowboat/drafts";
/// Sealed bodies: `{DRAFT_BYTES}/{account}/{hash}`; every node keeps its own.
pub const DRAFT_BYTES: &str = "rowboat/draft-bytes";
/// This node's saves not yet in the owner's index: `{DRAFT_LOCAL}/{id}`.
pub const DRAFT_LOCAL: &str = "rowboat/draft-local";
/// The link protocol a reader asks the owner for its index on.
pub const DRAFTS_PROTOCOL: &str = "drafts";
/// How long a draft save stays valid on its way to the owner, in milliseconds.
pub const DRAFT_TTL_MS: i64 = 10 * 60 * 1000;
/// How long the owner keeps a deleted draft's tombstone, in milliseconds: longer than a save's
/// validity plus the clock skew Baton allows.
pub const TOMBSTONE_TTL_MS: i64 = 60 * 60 * 1000;
/// How long the owner keeps a tombstone past [`TOMBSTONE_TTL_MS`] while drafts are mirrored to a
/// blind sync instance and the instance was not given it: the longest an instance keeps a draft.
pub const MIRRORED_TOMBSTONE_MS: i64 = 90 * 24 * 60 * 60 * 1000;
/// The largest sealed body.
pub const MAX_BODY: usize = 48 * 1024 * 1024;
/// The largest sealed summary.
pub const MAX_SUMMARY: usize = 8 * 1024;
/// Revisions are Unix milliseconds or just above; this bound (year 10889) keeps one save from
/// freezing a draft for good, and matches [`crate::commands::draft_key`].
pub const MAX_REVISION: u64 = 1 << 48;
/// The most entries one account's index holds, tombstones included.
pub const MAX_ENTRIES: usize = 4 * rowboat_api::MAX_DRAFTS;
pub(crate) const FORMAT: u8 = 1;
const BODY: &str = "rowboat-draft-v1";
const SUMMARY: &str = "rowboat-draft-summary-v1";

/// One draft in an account's index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftEntry {
    /// [`FORMAT`].
    pub v: u8,
    /// The draft id, a ULID.
    pub id: String,
    /// Higher wins.
    pub revision: u64,
    /// When the owner took it, Unix milliseconds of the owner's clock (the saving node's until
    /// then), so tombstones age by one clock.
    pub updated_at: i64,
    /// The send command it waits behind; hidden from lists meanwhile.
    #[serde(default)]
    pub sending: Option<String>,
    /// Deleted or sent: a tombstone without a body.
    #[serde(default)]
    pub deleted: bool,
    /// The account resource's key epoch the body and summary are sealed under.
    pub epoch: u64,
    /// The sealed body's hash.
    #[serde(default)]
    pub body: Option<[u8; 32]>,
    /// The sealed body's size in bytes.
    pub size: u64,
    /// Subject and counts, sealed like the body and written in lowercase hex, so lists open no
    /// body.
    #[serde(default)]
    pub summary: String,
}

impl DraftEntry {
    /// Whether the entry keeps every rule of its form: ids are ULIDs, a live entry has a body
    /// within [`MAX_BODY`] and a summary within [`MAX_SUMMARY`], a tombstone has neither.
    pub fn well_formed(&self) -> bool {
        let shape = if self.deleted {
            self.body.is_none() && self.summary.is_empty() && self.size == 0
        } else {
            self.body.is_some()
                && self.size > 0
                && self.size <= MAX_BODY as u64
                && !self.summary.is_empty()
                && self.summary.len() <= 2 * MAX_SUMMARY
                && unhex(&self.summary).is_some()
                && self.epoch > 0
        };
        self.v == FORMAT
            && shape
            && self.revision > 0
            && self.revision < MAX_REVISION
            && rowboat_api::is_ulid(&self.id)
            && self
                .sending
                .as_deref()
                .is_none_or(|s| rowboat_api::is_ulid(s) && !self.deleted)
    }

    /// The body's hash.
    pub fn body_hash(&self) -> Option<BlobHash> {
        self.body.map(BlobHash::from_bytes)
    }

    /// A tombstone of `id` at `revision`.
    pub fn tombstone(id: &str, revision: u64, at: i64) -> Self {
        Self {
            v: FORMAT,
            id: id.to_owned(),
            revision,
            updated_at: at,
            sending: None,
            deleted: true,
            epoch: 0,
            body: None,
            size: 0,
            summary: String::new(),
        }
    }
}

/// What a list shows of a draft, sealed in its entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    /// The subject.
    pub subject: String,
    /// To, Cc and Bcc together.
    pub recipients: u32,
    /// Attachments.
    pub attachments: u32,
}

impl Summary {
    /// The summary of `draft`.
    pub fn of(draft: &Draft) -> Self {
        Self {
            subject: draft.subject.clone(),
            recipients: (draft.to.len() + draft.cc.len() + draft.bcc.len()) as u32,
            attachments: draft.attachments.len() as u32,
        }
    }
}

/// A save of this node not yet in the owner's index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDraft {
    /// [`FORMAT`].
    pub v: u8,
    /// The account.
    pub account: String,
    /// The entry as saved here.
    pub entry: DraftEntry,
    /// The queue id of the command carrying it, while one is in the outbox.
    #[serde(default)]
    pub queue: Option<String>,
    /// The owner took it; it goes once this node's copy of the index reaches its revision.
    #[serde(default)]
    pub delivered: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks(2)
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

fn object(account: &AccountId, id: &str) -> Vec<u8> {
    let mut out = (account.as_str().len() as u64).to_be_bytes().to_vec();
    out.extend_from_slice(account.as_str().as_bytes());
    out.extend_from_slice(id.as_bytes());
    out
}

fn data_key(
    membership: &Membership,
    account: &AccountId,
    epoch: Option<u64>,
) -> Result<(u64, baton_seal::Key), SyncError> {
    let resource = account_resource(account.as_str()).ok_or(SyncError::NotAuthorized)?;
    let epoch = match epoch {
        Some(e) => e,
        None => membership
            .with_log(|l| l.state().resource(&resource).map(|r| r.epoch()))
            .filter(|e| *e > 0)
            .ok_or(SyncError::NotAuthorized)?,
    };
    let keys = membership.resource_keys(&resource, epoch)?;
    Ok((epoch, keys.data))
}

/// Seals `draft` (its id and revision set, every check passed) for `account` under the current
/// epoch's data key: the entry and the sealed body.
pub fn seal(
    membership: &Membership,
    account: &AccountId,
    draft: &Draft,
    updated_at: i64,
    sending: Option<String>,
) -> Result<(DraftEntry, Vec<u8>), SyncError> {
    if check::draft(draft).is_err() {
        return Err(SyncError::Malformed);
    }
    seal_any(membership, account, draft, updated_at, sending)
}

/// [`seal`] without `rowboat_api::check::draft`, as a hostile peer would: for the attack tests.
#[cfg(feature = "testing")]
pub fn seal_unchecked(
    membership: &Membership,
    account: &AccountId,
    draft: &Draft,
    updated_at: i64,
) -> Result<(DraftEntry, Vec<u8>), SyncError> {
    seal_any(membership, account, draft, updated_at, None)
}

fn seal_any(
    membership: &Membership,
    account: &AccountId,
    draft: &Draft,
    updated_at: i64,
    sending: Option<String>,
) -> Result<(DraftEntry, Vec<u8>), SyncError> {
    let id = draft.id.as_ref().ok_or(SyncError::Malformed)?.to_string();
    if draft.account.as_str() != account.as_str() {
        return Err(SyncError::Malformed);
    }
    let (epoch, key) = data_key(membership, account, None)?;
    let plain =
        zeroize::Zeroizing::new(serde_json::to_vec(draft).map_err(|_| SyncError::Malformed)?);
    let body = baton_seal::seal(
        &key,
        baton_seal::Context::new(BODY, &object(account, &id)),
        &plain,
    )
    .map_err(|_| SyncError::Malformed)?;
    let summary = serde_json::to_vec(&Summary::of(draft)).map_err(|_| SyncError::Malformed)?;
    let summary = baton_seal::seal(
        &key,
        baton_seal::Context::new(SUMMARY, &object(account, &id)),
        &summary,
    )
    .map_err(|_| SyncError::Malformed)?;
    let entry = DraftEntry {
        v: FORMAT,
        id,
        revision: draft.revision,
        updated_at,
        sending,
        deleted: false,
        epoch,
        body: Some(*BlobHash::of(&body).as_bytes()),
        size: body.len() as u64,
        summary: hex(&summary),
    };
    if !entry.well_formed() {
        return Err(SyncError::Busy);
    }
    Ok((entry, body))
}

/// Opens the body of `entry` of `account`: the bytes must hash to its body, open under its epoch
/// and hold a draft of this id and account that passes `rowboat_api::check::draft`. The draft's
/// revision becomes the entry's.
pub fn open(
    membership: &Membership,
    account: &AccountId,
    entry: &DraftEntry,
    bytes: &[u8],
) -> Result<Draft, SyncError> {
    let hash = entry.body_hash().ok_or(SyncError::Malformed)?;
    if !hash.matches(bytes) {
        return Err(SyncError::Unverified);
    }
    let (_, key) = data_key(membership, account, Some(entry.epoch))?;
    let plain = zeroize::Zeroizing::new(
        baton_seal::open(
            &key,
            baton_seal::Context::new(BODY, &object(account, &entry.id)),
            bytes,
        )
        .map_err(|_| SyncError::Unverified)?,
    );
    let mut draft: Draft = serde_json::from_slice(&plain).map_err(|_| SyncError::Malformed)?;
    if draft.id.as_ref().map(|d| d.as_str()) != Some(entry.id.as_str())
        || draft.account.as_str() != account.as_str()
        || check::draft(&draft).is_err()
    {
        return Err(SyncError::Malformed);
    }
    draft.revision = entry.revision;
    Ok(draft)
}

/// Opens the summary of `entry` of `account`.
pub fn open_summary(
    membership: &Membership,
    account: &AccountId,
    entry: &DraftEntry,
) -> Result<Summary, SyncError> {
    let (_, key) = data_key(membership, account, Some(entry.epoch))?;
    let plain = baton_seal::open(
        &key,
        baton_seal::Context::new(SUMMARY, &object(account, &entry.id)),
        &unhex(&entry.summary).ok_or(SyncError::Malformed)?,
    )
    .map_err(|_| SyncError::Unverified)?;
    let s: Summary = serde_json::from_slice(&plain).map_err(|_| SyncError::Malformed)?;
    if !check::one_line(&s.subject, rowboat_api::MAX_SUBJECT_CHARS) {
        return Err(SyncError::Malformed);
    }
    Ok(s)
}

/// The messages of the drafts protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DraftsMsg {
    Ask {
        v: u8,
        accounts: Vec<String>,
    },
    Index {
        accounts: Vec<(String, Vec<DraftEntry>)>,
    },
}

pub(crate) const MAX_INDEX_FRAME: usize = 16 * 1024 * 1024;

pub(crate) fn decode_msg(bytes: &[u8]) -> Result<DraftsMsg, SyncError> {
    if bytes.len() > MAX_INDEX_FRAME {
        return Err(SyncError::Malformed);
    }
    let msg: DraftsMsg = rowboat_group::wire::decode(bytes).map_err(|_| SyncError::Malformed)?;
    let ok = match &msg {
        DraftsMsg::Ask { v, accounts } => {
            *v == FORMAT && accounts.len() <= crate::heads::MAX_ACCOUNTS
        }
        DraftsMsg::Index { accounts } => {
            accounts.len() <= crate::heads::MAX_ACCOUNTS
                && accounts.iter().all(|(_, e)| e.len() <= MAX_ENTRIES)
        }
    };
    ok.then_some(msg).ok_or(SyncError::Malformed)
}

/// Runs the drafts protocol's decoders over `bytes`, for the fuzz target. Never panics.
pub fn fuzz_drafts(bytes: &[u8]) {
    let _ = decode_msg(bytes);
    let _ = serde_json::from_slice::<DraftEntry>(bytes).map(|e| e.well_formed());
    let _ = serde_json::from_slice::<LocalDraft>(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> DraftEntry {
        DraftEntry {
            v: FORMAT,
            id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            revision: 7,
            updated_at: 1,
            sending: None,
            deleted: false,
            epoch: 1,
            body: Some([3; 32]),
            size: 10,
            summary: "ab".repeat(40),
        }
    }

    #[test]
    fn entries_keep_their_form() {
        assert!(entry().well_formed());
        let t = DraftEntry::tombstone("01ARZ3NDEKTSV4RRFFQ69G5FAV", 9, 2);
        assert!(t.well_formed());
        let bad = [
            DraftEntry {
                id: "../x".into(),
                ..entry()
            },
            DraftEntry {
                revision: 0,
                ..entry()
            },
            DraftEntry {
                body: None,
                ..entry()
            },
            DraftEntry {
                size: MAX_BODY as u64 + 1,
                ..entry()
            },
            DraftEntry {
                summary: "00".repeat(MAX_SUMMARY + 1),
                ..entry()
            },
            DraftEntry {
                sending: Some("nope".into()),
                ..entry()
            },
            DraftEntry {
                body: Some([1; 32]),
                ..t.clone()
            },
            DraftEntry {
                sending: Some("01ARZ3NDEKTSV4RRFFQ69G5FAV".into()),
                ..t.clone()
            },
            DraftEntry {
                summary: "ABCD".into(),
                ..entry()
            },
            DraftEntry {
                summary: "abc".into(),
                ..entry()
            },
            DraftEntry { v: 2, ..entry() },
        ];
        for b in bad {
            assert!(!b.well_formed(), "{b:?}");
        }
    }

    #[test]
    fn hex_round_trips() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex("0g").is_none());
    }

    #[test]
    fn asks_and_indexes_are_capped() {
        let ask = DraftsMsg::Ask {
            v: FORMAT,
            accounts: vec!["a".into(); crate::heads::MAX_ACCOUNTS + 1],
        };
        assert!(decode_msg(&rowboat_group::wire::encode(&ask)).is_err());
        let index = DraftsMsg::Index {
            accounts: vec![("a".into(), vec![entry(); MAX_ENTRIES + 1])],
        };
        assert!(decode_msg(&rowboat_group::wire::encode(&index)).is_err());
        let ok = DraftsMsg::Index {
            accounts: vec![("a".into(), vec![entry()])],
        };
        assert_eq!(decode_msg(&rowboat_group::wire::encode(&ok)).unwrap(), ok);
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_decode_without_panicking(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            fuzz_drafts(&bytes);
        }
    }
}
