//! "Continue on another device" (rowboat GROUP.md, "Hooks for Continue on another device"): what
//! a device shows, as ids only (and a search's words, app question 51), sent to the group's other
//! devices with a short time-to-live. Nothing of an activity is ever logged: the `Debug` forms
//! here print no search words.

use std::pin::Pin;

use futures::Stream;
use serde::{Deserialize, Serialize};

use crate::NodeError;
use crate::check::one_line;
use crate::ids::{AccountId, DraftId, MailboxId, MessageId};
use crate::types::{MAX_QUERY_CHARS, MailboxRole};

/// The longest time-to-live of an activity, in seconds: 5 minutes.
pub const MAX_ACTIVITY_TTL_SECS: u32 = 300;
/// Most activity events buffered per subscriber before it gets [`ActivityEvent::Lagged`].
pub const ACTIVITY_EVENT_BUFFER: usize = 64;

/// What a device shows.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActivityView {
    /// The mailboxes with a role, of one account or of every account, scrolled to `anchor`.
    Role {
        /// The account; none for every account.
        #[serde(default)]
        account: Option<AccountId>,
        /// The role.
        role: MailboxRole,
        /// The message at the top of the list.
        #[serde(default)]
        anchor: Option<MessageId>,
    },
    /// One mailbox of one account, scrolled to `anchor`.
    Mailbox {
        /// The account.
        account: AccountId,
        /// The mailbox.
        mailbox: MailboxId,
        /// The message at the top of the list.
        #[serde(default)]
        anchor: Option<MessageId>,
    },
    /// An open message.
    Message {
        /// The account.
        account: AccountId,
        /// The message.
        message: MessageId,
    },
    /// A draft being written; its text and cursor travel with the synced drafts.
    Draft {
        /// The account it is sent from.
        account: AccountId,
        /// The draft.
        draft: DraftId,
    },
    /// A search. The words travel sealed to the receiving node and are never logged.
    Search {
        /// The account searched; none for every account.
        #[serde(default)]
        account: Option<AccountId>,
        /// The words: one line, 1 to [`MAX_QUERY_CHARS`] characters.
        query: String,
    },
}

impl std::fmt::Debug for ActivityView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Role {
                account,
                role,
                anchor,
            } => f
                .debug_struct("Role")
                .field("account", account)
                .field("role", role)
                .field("anchor", anchor)
                .finish(),
            Self::Mailbox {
                account,
                mailbox,
                anchor,
            } => f
                .debug_struct("Mailbox")
                .field("account", account)
                .field("mailbox", mailbox)
                .field("anchor", anchor)
                .finish(),
            Self::Message { account, message } => f
                .debug_struct("Message")
                .field("account", account)
                .field("message", message)
                .finish(),
            Self::Draft { account, draft } => f
                .debug_struct("Draft")
                .field("account", account)
                .field("draft", draft)
                .finish(),
            Self::Search { account, .. } => f
                .debug_struct("Search")
                .field("account", account)
                .finish_non_exhaustive(),
        }
    }
}

impl ActivityView {
    /// The one account it names, `None` for every account.
    pub fn account(&self) -> Option<&AccountId> {
        match self {
            Self::Role { account, .. } | Self::Search { account, .. } => account.as_ref(),
            Self::Mailbox { account, .. }
            | Self::Message { account, .. }
            | Self::Draft { account, .. } => Some(account),
        }
    }
}

/// One activity to publish: the view and how long it lasts, or the end of the last one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    /// The view; none ends the activity this device published last.
    #[serde(default)]
    pub view: Option<ActivityView>,
    /// Seconds it lasts, 1 to [`MAX_ACTIVITY_TTL_SECS`]; 0 with an end.
    pub ttl_secs: u32,
}

impl Activity {
    /// `view` for `ttl_secs`.
    pub fn new(view: ActivityView, ttl_secs: u32) -> Self {
        Self {
            view: Some(view),
            ttl_secs,
        }
    }

    /// The end of the last activity.
    pub fn end() -> Self {
        Self {
            view: None,
            ttl_secs: 0,
        }
    }
}

/// An activity's rules: a view with a time-to-live of 1 to [`MAX_ACTIVITY_TTL_SECS`] seconds, or
/// an end with 0; a search's words one line of 1 to [`MAX_QUERY_CHARS`] characters, not blank.
pub fn check(activity: &Activity) -> Result<(), NodeError> {
    let ok = match &activity.view {
        None => activity.ttl_secs == 0,
        Some(view) => {
            (1..=MAX_ACTIVITY_TTL_SECS).contains(&activity.ttl_secs)
                && match view {
                    ActivityView::Search { query, .. } => {
                        !query.trim().is_empty() && one_line(query, MAX_QUERY_CHARS)
                    }
                    _ => true,
                }
        }
    };
    if ok {
        Ok(())
    } else {
        Err(NodeError::InvalidInput)
    }
}

/// Activity traffic for this device. Kept apart from [`crate::NodeEvent`] so apps that match node
/// events exhaustively keep compiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActivityEvent {
    /// Another device of the group published an activity, or ended its last one (`view` none).
    /// Raised only after every check: the sender counts in the group log, the signal had not
    /// expired by this node's clock, and every id exists in this node's replica for an account it
    /// reads. A newer activity from the same device replaces the older one.
    Received {
        /// The sending node's id.
        from: String,
        /// What it shows; none when it ended.
        view: Option<ActivityView>,
        /// When it expires by this node's clock, milliseconds since the epoch; never later than
        /// the time-to-live from when the sender stamped it.
        expires_at: i64,
    },
    /// The subscriber fell behind and missed events.
    Lagged {
        /// How many were missed.
        missed: u64,
    },
}

/// A subscription to [`ActivityEvent`]s, bounded like [`crate::EventStream`].
pub type ActivityEventStream = Pin<Box<dyn Stream<Item = ActivityEvent> + Send>>;

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> AccountId {
        AccountId::new(format!("a{}", "q".repeat(26))).unwrap()
    }

    fn search(query: &str) -> ActivityView {
        ActivityView::Search {
            account: None,
            query: query.into(),
        }
    }

    #[test]
    fn activities_keep_their_rules() {
        let message = ActivityView::Message {
            account: account(),
            message: MessageId::new("0".repeat(64)).unwrap(),
        };
        assert!(check(&Activity::new(message.clone(), 1)).is_ok());
        assert!(check(&Activity::new(message.clone(), MAX_ACTIVITY_TTL_SECS)).is_ok());
        assert!(check(&Activity::end()).is_ok());
        assert!(check(&Activity::new(search(&"w".repeat(MAX_QUERY_CHARS)), 60)).is_ok());
        for bad in [
            Activity::new(message.clone(), 0),
            Activity::new(message.clone(), MAX_ACTIVITY_TTL_SECS + 1),
            Activity {
                view: None,
                ttl_secs: 1,
            },
            Activity::new(search(""), 60),
            Activity::new(search("   "), 60),
            Activity::new(search("a\nb"), 60),
            Activity::new(search("a\u{7}b"), 60),
            Activity::new(search(&"w".repeat(MAX_QUERY_CHARS + 1)), 60),
        ] {
            assert_eq!(check(&bad), Err(NodeError::InvalidInput), "{bad:?}");
        }
    }

    #[test]
    fn debug_forms_never_carry_the_words() {
        let canary = "canary-words-7f3a";
        let view = search(canary);
        let event = ActivityEvent::Received {
            from: "a".repeat(52),
            view: Some(view.clone()),
            expires_at: 1,
        };
        for text in [
            format!("{view:?}"),
            format!("{:?}", Activity::new(view.clone(), 10)),
            format!("{event:?}"),
            format!("{event:#?}"),
        ] {
            assert!(!text.contains(canary), "{text}");
        }
    }

    #[test]
    fn the_json_form_is_tagged() {
        let view = ActivityView::Role {
            account: None,
            role: MailboxRole::Inbox,
            anchor: None,
        };
        let json = serde_json::to_value(Activity::new(view.clone(), 30)).unwrap();
        assert_eq!(json["view"]["kind"], "role");
        assert_eq!(json["view"]["role"], "inbox");
        let back: Activity =
            serde_json::from_str(r#"{"view":{"kind":"role","role":"inbox"},"ttl_secs":30}"#)
                .unwrap();
        assert_eq!(back, Activity::new(view, 30));
        assert_eq!(
            account(),
            *ActivityView::Message {
                account: account(),
                message: MessageId::new("0".repeat(64)).unwrap(),
            }
            .account()
            .unwrap()
        );
    }
}
