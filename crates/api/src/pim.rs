//! Calendars and contacts (docs/PIM.md): where an account's calendars and address books are, what
//! the node reads from them, the writes it queues through the account's owner, invitations, and
//! the proposals it finds in mail for the person to accept.

use serde::{Deserialize, Serialize};

use crate::{AccountId, CollectionId, ItemId, MessageId, NodeError, ProposalId};

/// The largest calendar object or contact card a write takes.
pub const MAX_OBJECT_BYTES: usize = 1 << 20;
/// The most content lines of an object a write takes.
pub const MAX_OBJECT_LINES: usize = 20_000;
/// The longest content line, before unfolding.
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// The deepest nesting of components (`VCALENDAR` > `VEVENT` > `VALARM` is 3).
pub const MAX_DEPTH: usize = 6;
/// The longest address a [`PimSetup`] takes.
pub const MAX_PIM_URL: usize = 2048;
/// The longest comment of an answer to an invitation.
pub const MAX_COMMENT_CHARS: usize = 500;
/// The longest version precondition (an ETag).
pub const MAX_VERSION_BYTES: usize = 512;
/// The most rows of one page of events or contacts.
pub const MAX_OBJECT_PAGE: usize = 500;

/// The service an account's calendars and contacts are at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PimKind {
    /// CalDAV and CardDAV.
    Dav,
    /// JMAP for Calendars and Contacts; `calendars` is the JMAP session address.
    Jmap,
    /// Google Calendar and People (needs OAuth, not offered by the node yet).
    Google,
    /// Microsoft Graph calendars and contacts (needs OAuth, not offered by the node yet).
    Graph,
}

/// Where an account's calendars and contacts are. Holds no secret: they sign in with the
/// account's password unless [`crate::NodeApi::set_calendars`] is given one of their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PimSetup {
    /// The service.
    pub kind: PimKind,
    /// Where calendars are looked for: a server (its well-known address is asked), a DAV root, a
    /// principal, a home set or one calendar. `https` only.
    pub calendars: Option<String>,
    /// The same for address books.
    pub contacts: Option<String>,
    /// The user name, when not the account's.
    pub username: Option<String>,
}

/// Checks a setup: at least one address, each an `https` address (plain `http` only to
/// loopback) without credentials, white space or control characters, at most [`MAX_PIM_URL`]
/// bytes; a user name of at most 320 bytes without control characters.
pub fn check_setup(setup: &PimSetup) -> Result<(), NodeError> {
    if setup.calendars.is_none() && setup.contacts.is_none() {
        return Err(NodeError::InvalidInput);
    }
    for url in setup.calendars.iter().chain(setup.contacts.iter()) {
        if !plausible_url(url) {
            return Err(NodeError::InvalidInput);
        }
    }
    if let Some(u) = &setup.username
        && (u.is_empty() || u.len() > 320 || u.chars().any(char::is_control))
    {
        return Err(NodeError::InvalidInput);
    }
    Ok(())
}

fn plausible_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > MAX_PIM_URL
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        let host = r.split(['/', '?', '#']).next().unwrap_or_default();
        let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
        if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
            return false;
        }
        r
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty() && !authority.contains('@')
}

/// A calendar or an address book.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionKind {
    /// Events and tasks.
    Calendar,
    /// Contacts.
    AddressBook,
}

/// A calendar or an address book of an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionSummary {
    /// The account.
    pub account: AccountId,
    /// The provider's id.
    pub id: CollectionId,
    /// What it holds.
    pub kind: CollectionKind,
    /// Its name, display text.
    pub name: String,
    /// Its color as the provider gives it (`#rrggbb` or `#rrggbbaa` only).
    pub color: Option<String>,
    /// The provider refuses writes to it.
    pub read_only: bool,
    /// How many objects it holds.
    pub count: u64,
}

/// One object of a collection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectRef {
    /// The account.
    pub account: AccountId,
    /// The collection.
    pub collection: CollectionId,
    /// The provider's id of the object in it.
    pub item: ItemId,
}

/// Events overlapping `[from, to)`, Unix milliseconds; recurring events are listed once, from
/// their first instance, and not expanded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRange {
    /// Only events ending after this time.
    pub from: Option<i64>,
    /// Only events starting before this time.
    pub to: Option<i64>,
}

/// A page of events or contacts of one collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectQuery {
    /// The account.
    pub account: AccountId,
    /// The collection.
    pub collection: CollectionId,
    /// Only events in this range (ignored for contacts).
    pub range: TimeRange,
    /// Rows strictly after this item id.
    pub after: Option<ItemId>,
    /// At most this many rows, 1 to [`MAX_OBJECT_PAGE`].
    pub limit: u32,
}

/// Rows by item id and where the next page starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectPage<T> {
    /// The rows.
    pub items: Vec<T>,
    /// Pass as [`ObjectQuery::after`] for the next page; `None` on the last page.
    pub next: Option<ItemId>,
}

/// An event or task as the node's database reads it from the original object. Display text
/// only, never authoritative: the original bytes come from [`crate::NodeApi::object_raw`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEvent {
    /// Where it is.
    pub object: ObjectRef,
    /// The provider's version, for writes made against it.
    pub version: Option<String>,
    /// `event` or `task`.
    pub kind: String,
    /// The `UID`.
    pub uid: Option<String>,
    /// The title.
    pub summary: Option<String>,
    /// Start, Unix milliseconds.
    pub start: Option<i64>,
    /// End (exclusive), Unix milliseconds.
    pub end: Option<i64>,
    /// It lasts whole days.
    pub all_day: bool,
    /// The zone the start is written in.
    pub time_zone: Option<String>,
    /// It repeats; instances are not expanded.
    pub recurring: bool,
    /// `CONFIRMED`, `TENTATIVE`, `CANCELLED`.
    pub status: Option<String>,
    /// The organizer's address.
    pub organizer: Option<String>,
    /// Attendee addresses.
    pub attendees: Vec<String>,
    /// False when the original could not be read.
    pub available: bool,
}

/// A contact card as the node's database reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactCard {
    /// Where it is.
    pub object: ObjectRef,
    /// The provider's version.
    pub version: Option<String>,
    /// The `UID`.
    pub uid: Option<String>,
    /// The display name.
    pub full_name: Option<String>,
    /// Addresses, lower case.
    pub emails: Vec<String>,
    /// Phone numbers as written.
    pub phones: Vec<String>,
    /// The organization.
    pub organization: Option<String>,
    /// False when the original could not be read.
    pub available: bool,
}

/// An object's original bytes, for the app to show through its sandbox or to edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawObject {
    /// Where it is.
    pub object: ObjectRef,
    /// The provider's version of exactly these bytes.
    pub version: Option<String>,
    /// Their media type, such as `text/calendar` or `text/vcard`.
    pub content_type: String,
    /// The bytes.
    pub bytes: bytes::Bytes,
}

/// A write of a whole object to a collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutObject {
    /// The account.
    pub account: AccountId,
    /// The collection; its kind decides whether an iCalendar object or a vCard is expected.
    pub collection: CollectionId,
    /// The object to replace; `None` creates one.
    pub item: Option<ItemId>,
    /// Replace only while the provider's version is still this one.
    pub if_version: Option<String>,
    /// Tell the attendees when the account organizes the event.
    pub notify: bool,
}

/// An answer to an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationAnswer {
    /// Going.
    Accepted,
    /// Not going.
    Declined,
    /// Maybe.
    Tentative,
}

/// Checks a version precondition: 1 to [`MAX_VERSION_BYTES`] bytes of printable ASCII.
pub fn check_version(version: &str) -> Result<(), NodeError> {
    if version.is_empty()
        || version.len() > MAX_VERSION_BYTES
        || !version.bytes().all(|b| (0x20..0x7f).contains(&b))
    {
        return Err(NodeError::InvalidInput);
    }
    Ok(())
}

/// Checks a comment for an organizer: at most [`MAX_COMMENT_CHARS`] characters without control
/// characters other than line breaks.
pub fn check_comment(comment: &str) -> Result<(), NodeError> {
    if comment.chars().count() > MAX_COMMENT_CHARS
        || comment.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(NodeError::InvalidInput);
    }
    Ok(())
}

/// Checks the framing of an object for a collection of `kind`, without reading what it says:
/// 1 to [`MAX_OBJECT_BYTES`] bytes of UTF-8, no control characters other than tab, CR and LF,
/// every CR followed by LF, at most [`MAX_OBJECT_LINES`] lines of at most [`MAX_LINE_BYTES`]
/// bytes, every content line a `name:value` line or a continuation, `BEGIN` and `END` balanced
/// to at most [`MAX_DEPTH`], exactly one top-level `VCALENDAR` (with at least one `VEVENT`,
/// `VTODO` or `VJOURNAL` and no `METHOD`, which only iTIP messages carry) or one `VCARD`.
pub fn check_object(kind: CollectionKind, bytes: &[u8]) -> Result<(), NodeError> {
    let bad = Err(NodeError::InvalidInput);
    if bytes.is_empty() || bytes.len() > MAX_OBJECT_BYTES {
        return bad;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bad;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return bad;
    }
    let raw = text.as_bytes();
    for (i, b) in raw.iter().enumerate() {
        if *b == b'\r' && raw.get(i + 1) != Some(&b'\n') {
            return bad;
        }
    }
    let want = match kind {
        CollectionKind::Calendar => "VCALENDAR",
        CollectionKind::AddressBook => "VCARD",
    };
    let mut stack: Vec<String> = Vec::new();
    let mut tops = 0usize;
    let mut items = 0usize;
    let mut method = false;
    let mut lines = 0usize;
    let mut started = false;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.len() > MAX_LINE_BYTES {
            return bad;
        }
        if line.is_empty() {
            continue;
        }
        lines += 1;
        if lines > MAX_OBJECT_LINES {
            return bad;
        }
        if line.starts_with([' ', '\t']) {
            if !started {
                return bad;
            }
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return bad;
        };
        let name = name.split(';').next().unwrap_or_default();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return bad;
        }
        let name = name.rsplit('.').next().unwrap_or(name);
        if name.eq_ignore_ascii_case("BEGIN") {
            let component = value.trim().to_ascii_uppercase();
            if component.is_empty() || stack.len() >= MAX_DEPTH {
                return bad;
            }
            if stack.is_empty() {
                if component != want || tops > 0 {
                    return bad;
                }
                tops += 1;
            } else if kind == CollectionKind::AddressBook {
                return bad;
            }
            if stack.len() == 1 && matches!(component.as_str(), "VEVENT" | "VTODO" | "VJOURNAL") {
                items += 1;
            }
            stack.push(component);
            started = true;
        } else if name.eq_ignore_ascii_case("END") {
            match stack.pop() {
                Some(open) if open == value.trim().to_ascii_uppercase() => {}
                _ => return bad,
            }
        } else {
            if stack.is_empty() {
                return bad;
            }
            if stack.len() == 1 && name.eq_ignore_ascii_case("METHOD") {
                method = true;
            }
        }
    }
    if !stack.is_empty() || tops != 1 {
        return bad;
    }
    if kind == CollectionKind::Calendar && (items == 0 || method) {
        return bad;
    }
    Ok(())
}

/// A start or end of an event proposal as the message wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalTime {
    /// The local day, `YYYY-MM-DD`.
    pub date: String,
    /// The local time, `HH:MM`; `None` for a whole day.
    pub time: Option<String>,
    /// `utc`, an offset (`+02:00`), a zone identifier, an abbreviation as written, `floating`
    /// or `all_day`.
    pub zone: String,
    /// Unix seconds, when the zone fixes them.
    pub utc: Option<i64>,
}

/// An event the node found in a message, for the person to add, edit or dismiss. Never added
/// on its own. Every text field is display text from the message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventProposal {
    /// Its id: the message and the proposal's key.
    pub id: ProposalId,
    /// The account the message is in.
    pub account: AccountId,
    /// The message.
    pub message: MessageId,
    /// `meeting`, `flight`, `lodging`, `train`, `bus`, `rental_car`, `taxi`, `event`,
    /// `restaurant`, `appointment`.
    pub kind: String,
    /// `add`, `update` or `cancel`.
    pub change: String,
    /// The title.
    pub title: String,
    /// The start.
    pub start: ProposalTime,
    /// The end.
    pub end: Option<ProposalTime>,
    /// Where.
    pub place: Option<String>,
    /// The arrival place of a trip.
    pub destination: Option<String>,
    /// The confirmation code.
    pub confirmation: Option<String>,
    /// The company.
    pub provider: Option<String>,
    /// The invitation's organizer as written; never evidence of who sent it.
    pub organizer: Option<String>,
    /// The invitation's `UID`.
    pub uid: Option<String>,
    /// `invitation`, `reservation` or `text`.
    pub source: String,
    /// `certain`, `likely` or `possible`.
    pub confidence: String,
    /// What to show next to it (`organizer_not_sender`, `in_past`, ...).
    pub warnings: Vec<String>,
    /// A calendar of the account already holds an event with its `UID`.
    pub in_calendar: bool,
}

/// Addresses the node thinks are one person, for the person to keep as one contact card or
/// dismiss. Never merged on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactCandidate {
    /// 16 lowercase hex characters from the sorted addresses.
    pub key: String,
    /// The account whose mail it comes from.
    pub account: AccountId,
    /// The addresses, sorted.
    pub addresses: Vec<String>,
    /// Display names seen, most frequent first.
    pub names: Vec<String>,
    /// Why the addresses were linked (`same_name`, `local_parts_match_name`, `same_domain`,
    /// `reply_to`).
    pub reasons: Vec<String>,
    /// `likely` or `possible`.
    pub confidence: String,
    /// A role from signatures, display only.
    pub role: Option<String>,
    /// An organization from signatures, display only.
    pub organization: Option<String>,
}

/// Whether `key` is a candidate key: 16 lowercase hex characters.
pub fn is_candidate_key(key: &str) -> bool {
    key.len() == 16
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VEVENT\r\nUID:e1@example.com\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T090000Z\r\nSUMMARY:Lunch with\r\n  a folded title\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    const CARD: &str =
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Example\r\nEMAIL:ada@example.com\r\nEND:VCARD\r\n";

    fn cal(text: &str) -> Result<(), NodeError> {
        check_object(CollectionKind::Calendar, text.as_bytes())
    }

    #[test]
    fn well_formed_objects_pass() {
        assert_eq!(cal(EVENT), Ok(()));
        assert_eq!(cal(&EVENT.replace("\r\n", "\n")), Ok(()));
        assert_eq!(
            check_object(CollectionKind::AddressBook, CARD.as_bytes()),
            Ok(())
        );
        assert_eq!(
            check_object(
                CollectionKind::AddressBook,
                format!("\u{feff}{CARD}").as_bytes()
            ),
            Ok(())
        );
    }

    #[test]
    fn vuln_hostile_framing_is_refused() {
        let bad = |t: &str| assert_eq!(cal(t), Err(NodeError::InvalidInput), "{t:?}");
        bad("");
        bad(CARD);
        bad(&EVENT.replace("VERSION:2.0", "METHOD:REQUEST"));
        bad(&EVENT.replace("SUMMARY:Lunch with", "SUMMARY:Lunch\0with"));
        bad(&EVENT.replace(
            "SUMMARY:Lunch with",
            "SUMMARY:Lunch\rATTENDEE:mailto:x@evil.example",
        ));
        bad(&EVENT.replace("SUMMARY:Lunch with", "SUMMARY:Lunch\u{1b}[31m"));
        bad(&EVENT.replace("END:VALARM\r\n", ""));
        bad(&EVENT.replace("END:VEVENT", "END:VTODO"));
        bad(&format!("{EVENT}{EVENT}"));
        bad(&format!("X-BEFORE:1\r\n{EVENT}"));
        bad(&format!(" continuation\r\n{EVENT}"));
        bad(&EVENT.replace("SUMMARY:Lunch with", "SUMMARY Lunch with"));
        bad(&EVENT.replace("SUMMARY:Lunch with", "SUM<MARY:Lunch"));
        bad("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n");
        let mut deep = String::from("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n");
        for _ in 0..MAX_DEPTH {
            deep.push_str("BEGIN:X\r\n");
        }
        for _ in 0..MAX_DEPTH {
            deep.push_str("END:X\r\n");
        }
        deep.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
        bad(&deep);
        let mut invalid = EVENT.as_bytes().to_vec();
        invalid.insert(40, 0xff);
        assert_eq!(
            check_object(CollectionKind::Calendar, &invalid),
            Err(NodeError::InvalidInput)
        );
        let long = EVENT.replace(
            "SUMMARY:Lunch with",
            &format!("SUMMARY:{}", "x".repeat(MAX_LINE_BYTES)),
        );
        bad(&long);
        let many = EVENT.replace("SUMMARY:Lunch with", &"X-A:1\r\n".repeat(MAX_OBJECT_LINES));
        bad(&many);
        let huge = EVENT.replace(
            "SUMMARY:Lunch with",
            &format!("X-A:{}\r\n", "y".repeat(1000)).repeat(MAX_OBJECT_BYTES / 1000),
        );
        bad(&huge);
        let card = |t: &str| check_object(CollectionKind::AddressBook, t.as_bytes());
        assert_eq!(
            card(&CARD.replace("FN:Ada Example", "BEGIN:VEVENT\r\nEND:VEVENT")),
            Err(NodeError::InvalidInput)
        );
        assert_eq!(card(EVENT), Err(NodeError::InvalidInput));
    }

    #[test]
    fn setups_need_an_encrypted_address_without_credentials() {
        let setup = |c: &str| PimSetup {
            kind: PimKind::Dav,
            calendars: Some(c.into()),
            contacts: None,
            username: None,
        };
        assert_eq!(check_setup(&setup("https://dav.example.com/")), Ok(()));
        assert_eq!(check_setup(&setup("http://127.0.0.1:8080/dav")), Ok(()));
        for bad in [
            "http://dav.example.com/",
            "https://ada:pw@dav.example.com/",
            "https://dav.example.com/ x",
            "ftp://dav.example.com/",
            "https://",
            "dav.example.com",
            "http://127.0.0.1.evil.example/",
        ] {
            assert_eq!(
                check_setup(&setup(bad)),
                Err(NodeError::InvalidInput),
                "{bad}"
            );
        }
        assert_eq!(
            check_setup(&PimSetup {
                kind: PimKind::Dav,
                calendars: None,
                contacts: None,
                username: None
            }),
            Err(NodeError::InvalidInput)
        );
    }

    proptest::proptest! {
        #[test]
        fn framing_checks_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048), text in "\\PC{0,400}") {
            let _ = check_object(CollectionKind::Calendar, &bytes);
            let _ = check_object(CollectionKind::AddressBook, &bytes);
            let _ = check_object(CollectionKind::Calendar, format!("BEGIN:VCALENDAR\r\n{text}\r\nEND:VCALENDAR\r\n").as_bytes());
        }
    }

    #[test]
    fn versions_comments_and_keys() {
        assert!(check_version("\"abc-1\"").is_ok());
        assert!(check_version("").is_err());
        assert!(check_version("a\r\nb").is_err());
        assert!(check_comment("See you\nthere").is_ok());
        assert!(check_comment("\u{7}").is_err());
        assert!(check_comment(&"x".repeat(MAX_COMMENT_CHARS + 1)).is_err());
        assert!(is_candidate_key("0123456789abcdef"));
        assert!(!is_candidate_key("0123456789ABCDEF"));
    }
}
