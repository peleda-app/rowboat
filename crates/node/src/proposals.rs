//! Proposals from mail (docs/PIM.md, "Proposals"): events from bento-events and contact cards
//! from bento-contacts, found by this node from its own replica and offered to the person, never
//! added on their own.
//!
//! The parser adapter, which sees rinse's checked facts, decides the sender's trust from the
//! account's own receiver ([`sender_trust`]) and tags the message `sender.aligned` when it is
//! aligned; it runs bento's planner on aligned or unaligned messages alike (the planner's own
//! gate withholds every proposal from a sender that is not aligned) and keeps a message's
//! proposals at `rowboat/proposals/{account}/{message}`, tagging the message `proposal.events`.
//! Nothing a peer sends ever becomes a proposal: each node finds its own, and accepting takes
//! only an id, so the event or card written is the one this node found.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bento_input::{
    CalendarDate, CalendarMethod, EventStatus, Invitation, LocalDateTime, Organizer,
    ReservationFact, ReservationStatus, SenderAuth, SpamBucket, Trust, When,
};
use bytes::Bytes;
use rinse_mail::Rendered;
use rinse_mail::facts::{AuthMethod, AuthOutcome, StructuredItem};
use rowboat_api::{
    AccountId, CollectionKind, ContactCandidate, EventProposal, MessageId, NodeError, ProposalId,
    ProposalTime,
};
use serde::{Deserialize, Serialize};
use skein_core::TenantId;
use skein_storage::{ControlStore, Expect};

/// The tag of a message whose sender the account's receiver authenticated for its `From` domain.
pub(crate) const ALIGNED_TAG: &str = "sender.aligned";
/// The tag of a message with event proposals.
pub(crate) const EVENTS_TAG: &str = "proposal.events";
const PROPOSALS: &str = "rowboat/proposals";
const DISMISSED: &str = "rowboat/proposals-dismissed";
const ACCEPTED: &str = "rowboat/proposals-accepted";
const ACCEPTED_BY: &str = "rowboat/proposals-accepted-by";
const CANDIDATES_DISMISSED: &str = "rowboat/candidates-dismissed";
/// The most messages with proposals listed per account.
pub(crate) const MAX_LISTED: usize = 500;
/// The most recent messages read per account to find contact candidates.
pub(crate) const MAX_SCANNED: usize = 5_000;
/// The most objects of an account's collections read for `UID`s and card addresses.
pub(crate) const MAX_OBJECTS: usize = 20_000;
/// How long an accept whose command has not settled as far as this node heard is taken as still
/// running; after that it counts as settled and only what the calendars hold decides.
pub(crate) const ACCEPT_PENDING_MS: i64 = 24 * 60 * 60 * 1000;
/// The most accept commands whose outcome this node watches in memory.
const MAX_WATCHED: usize = 4096;

/// The trust of a rendered message's sender, decided from the topmost `Authentication-Results`
/// field and only when one of the account's receivers wrote it (rinse reports what the fields
/// say; only the receiver's own field is believed):
///
/// - one `From` field with one mailbox and a registrable domain, else `Unverified` when anything
///   was checked and `Unknown` otherwise;
/// - `Unverified` on a DMARC failure;
/// - `Aligned` on a DMARC pass for the `From`'s registrable domain, or a DKIM pass for it when
///   every `DKIM-Signature` of that domain signs `From`, has no `l=`, and every signature could
///   be read;
/// - `Unverified` when the receiver checked anything else, `Unknown` otherwise.
pub(crate) fn sender_trust(r: &Rendered, receivers: &[String]) -> Trust {
    let top = r
        .facts
        .auth
        .results
        .iter()
        .find(|a| a.position == 0)
        .filter(|a| rowboat_spam_signals::is_receiver(&a.authserv_id, receivers));
    let checked = top.is_some_and(|t| !t.methods.is_empty());
    let fallback = if checked {
        Trust::Unverified
    } else {
        Trust::Unknown
    };
    let header = &r.facts.header;
    let from = match r.headers.from.as_slice() {
        [one] if header.from_fields <= 1 && header.from_addresses <= 1 => {
            one.address.to_ascii_lowercase()
        }
        _ => return fallback,
    };
    let Some(domain) = from
        .rsplit_once('@')
        .and_then(|(_, d)| bento_insight_view::registrable_domain(d))
    else {
        return fallback;
    };
    let Some(top) = top else {
        return Trust::Unknown;
    };
    let reg = |d: &Option<String>| {
        d.as_deref()
            .and_then(bento_insight_view::registrable_domain)
    };
    if top
        .methods
        .iter()
        .any(|m| m.method == AuthMethod::Dmarc && m.result == AuthOutcome::Fail)
    {
        return Trust::Unverified;
    }
    let dmarc = top.methods.iter().any(|m| {
        m.method == AuthMethod::Dmarc
            && m.result == AuthOutcome::Pass
            && reg(&m.domain).as_deref() == Some(domain.as_str())
    });
    let dkim = top.methods.iter().any(|m| {
        m.method == AuthMethod::Dkim
            && m.result == AuthOutcome::Pass
            && reg(&m.domain).as_deref() == Some(domain.as_str())
    });
    let auth = &r.facts.auth;
    let signatures_hold = !auth.cap_hit
        && auth
            .signatures
            .iter()
            .filter(|s| reg(&s.d).as_deref() == Some(domain.as_str()))
            .all(|s| s.signed.from > 0 && !s.body_length);
    if dmarc || (dkim && signatures_hold) {
        Trust::Aligned { domain }
    } else {
        fallback
    }
}

fn date(d: &rinse_mail::facts::CalendarDate) -> CalendarDate {
    CalendarDate {
        year: d.year,
        month: d.month,
        day: d.day,
    }
}

fn when(w: &rinse_mail::facts::When) -> When {
    use rinse_mail::facts::When as W;
    match w {
        W::Instant(s) => When::Instant(*s),
        W::Local(l) => When::Local(LocalDateTime {
            date: date(&l.date),
            hour: l.hour,
            minute: l.minute,
            second: l.second,
        }),
        W::Date(d) => When::Date(date(d)),
    }
}

fn invitation(r: &Rendered) -> Option<Invitation> {
    use rinse_mail::facts::{CalendarMethod as M, EventStatus as S};
    let i = r.facts.invitation.as_ref()?;
    Some(Invitation {
        method: match i.method {
            M::Request => CalendarMethod::Request,
            M::Reply => CalendarMethod::Reply,
            M::Cancel => CalendarMethod::Cancel,
            M::Publish => CalendarMethod::Publish,
            M::Add => CalendarMethod::Add,
            M::Refresh => CalendarMethod::Refresh,
            M::Counter => CalendarMethod::Counter,
            M::DeclineCounter => CalendarMethod::DeclineCounter,
            M::Other => CalendarMethod::Other,
        },
        uid: i.uid.clone(),
        sequence: i.sequence,
        summary: i.summary.clone(),
        organizer: i.organizer.as_ref().map(|o| Organizer {
            address: o.address.clone(),
            name: o.name.clone(),
        }),
        start: i.start.as_ref().map(when),
        end: i.end.as_ref().map(when),
        time_zone: i.time_zone.clone(),
        end_time_zone: None,
        location: i.location.clone(),
        status: i.status.map(|s| match s {
            S::Tentative => EventStatus::Tentative,
            S::Confirmed => EventStatus::Confirmed,
            S::Cancelled => EventStatus::Cancelled,
        }),
        attendees: i.attendees,
        below_forward: r.facts.layout.forward_at.is_some(),
    })
}

fn reservations(r: &Rendered) -> Vec<ReservationFact> {
    use rinse_mail::facts::{ReservationKind as K, ReservationStatus as S};
    r.facts
        .structured
        .iter()
        .filter_map(|item| match item {
            StructuredItem::Reservation(x) => Some(x),
            _ => None,
        })
        .take(bento_input::MAX_RESERVATIONS)
        .map(|x| ReservationFact {
            kind: match x.kind {
                K::Flight => bento::ReservationKind::Flight,
                K::Lodging => bento::ReservationKind::Lodging,
                K::Train => bento::ReservationKind::Train,
                K::Bus => bento::ReservationKind::Bus,
                K::RentalCar => bento::ReservationKind::RentalCar,
                K::Event => bento::ReservationKind::Event,
                K::Food => bento::ReservationKind::Food,
            },
            status: x.status.map(|s| match s {
                S::Confirmed => ReservationStatus::Confirmed,
                S::Cancelled => ReservationStatus::Cancelled,
                S::Pending => ReservationStatus::Pending,
                S::Hold => ReservationStatus::Hold,
            }),
            reference: x.number.clone(),
            name: x.name.clone(),
            provider: x.provider.clone(),
            start: x.start.as_ref().map(when),
            end: x.end.as_ref().map(when),
            time_zone: None,
            end_time_zone: None,
            from: x.from.clone(),
            to: x.to.clone(),
            below_forward: false,
        })
        .collect()
}

/// What the parser keeps of a message's proposals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    v: u8,
    planner: String,
    proposals: Vec<bento_events::EventProposal>,
}

/// bento's planner behind the parser, with where it keeps what it found.
pub(crate) struct Proposer {
    analyzer: bento::Analyzer,
    planner: bento_events::Planner,
    control: Arc<dyn ControlStore>,
    tenant: TenantId,
}

impl Proposer {
    /// The proposer over bento's standard analyzer and planner; `None` when their embedded
    /// tables did not load.
    pub(crate) fn new(control: Arc<dyn ControlStore>, tenant: TenantId) -> Option<Self> {
        Some(Self {
            analyzer: bento::standard().ok()?,
            planner: bento_events::Planner::new().ok()?,
            control,
            tenant,
        })
    }

    /// What changes the proposals for some input.
    pub(crate) fn version(&self) -> String {
        let clean: String = self
            .planner
            .version()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .take(48)
            .collect();
        format!("events-{clean}")
    }

    /// The proposals of one rendered message: computed, kept when there are any (else any kept
    /// before are dropped), and whether there are any.
    pub(crate) async fn run(
        &self,
        raw: &Bytes,
        rendered: &Rendered,
        account: &str,
        trust: &Trust,
        spam: rowboat_spam::SpamVerdict,
    ) -> bool {
        let message = blake3::hash(raw).to_hex().to_string();
        let found = self.propose(&message, rendered, trust, spam);
        let path = format!("{PROPOSALS}/{account}/{message}");
        if found.proposals.is_empty() {
            let _ = self.control.delete(&self.tenant, &path, Expect::Any).await;
            return false;
        }
        let kept = Kept {
            v: 1,
            planner: found.planner,
            proposals: found.proposals,
        };
        let Ok(bytes) = serde_json::to_vec(&kept) else {
            return false;
        };
        self.control
            .put(&self.tenant, &path, Bytes::from(bytes), Expect::Any)
            .await
            .is_ok()
    }

    fn propose(
        &self,
        message: &str,
        rendered: &Rendered,
        trust: &Trust,
        spam: rowboat_spam::SpamVerdict,
    ) -> bento_events::Proposals {
        let mut input = rowboat_category_bento::BentoCategorizer::input_of(rendered);
        input.auth = SenderAuth {
            trust: trust.clone(),
            dkim_pass_domains: Vec::new(),
            spam: match spam {
                rowboat_spam::SpamVerdict::Clean => SpamBucket::Clean,
                rowboat_spam::SpamVerdict::Suspicious | rowboat_spam::SpamVerdict::Junk => {
                    SpamBucket::Suspicious
                }
                rowboat_spam::SpamVerdict::NotChecked => SpamBucket::NotChecked,
            },
        };
        input.invitation = invitation(rendered);
        input.reservations = reservations(rendered);
        if bento::verify(&input).is_err() {
            input.invitation = None;
            input.reservations = Vec::new();
        }
        let context = bento_events::Context {
            message: message.to_owned(),
            received: rendered.headers.date,
        };
        let analysis = self.analyzer.analyze(&input);
        self.planner.propose(&context, &input, &analysis)
    }
}

fn snake<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn display(text: &str, max: usize) -> String {
    rinse_text::normalize_line(text, max).text
}

fn opt(text: &Option<String>, max: usize) -> Option<String> {
    text.as_deref()
        .map(|t| display(t, max))
        .filter(|t| !t.is_empty())
}

fn time(t: &bento_events::EventTime) -> ProposalTime {
    use bento_events::Zone;
    ProposalTime {
        date: format!("{:04}-{:02}-{:02}", t.date.year, t.date.month, t.date.day),
        time: t.time.map(|c| format!("{:02}:{:02}", c.hour, c.minute)),
        zone: match &t.zone {
            Zone::Utc => "utc".into(),
            Zone::Offset { minutes } => {
                let sign = if *minutes < 0 { '-' } else { '+' };
                let m = minutes.unsigned_abs();
                format!("{sign}{:02}:{:02}", m / 60, m % 60)
            }
            Zone::Named { id } => display(id, 64),
            Zone::Abbreviation { abbr } => display(abbr, 16),
            Zone::Floating => "floating".into(),
            Zone::AllDay => "all_day".into(),
        },
        utc: t.utc,
    }
}

/// The `UID` an accepted proposal is written with: the invitation's own, else one from its key.
pub(crate) fn uid_of(p: &bento_events::EventProposal) -> String {
    match &p.uid {
        Some(uid) if !uid.is_empty() => uid.clone(),
        _ => format!("{}@proposal.peleda.invalid", p.key),
    }
}

fn api_proposal(
    account: &AccountId,
    message: &MessageId,
    p: &bento_events::EventProposal,
    in_calendar: bool,
) -> Option<EventProposal> {
    Some(EventProposal {
        id: ProposalId::of(message, &p.key)?,
        account: account.clone(),
        message: message.clone(),
        kind: snake(&p.kind),
        change: snake(&p.change),
        title: display(&p.title, bento_events::MAX_TITLE_CHARS),
        start: time(&p.start),
        end: p.end.as_ref().map(time),
        place: opt(&p.place, bento_events::MAX_PLACE_CHARS),
        destination: opt(&p.destination, bento_events::MAX_PLACE_CHARS),
        confirmation: opt(&p.confirmation, 64),
        provider: opt(&p.provider, 200),
        organizer: opt(&p.organizer, 320),
        uid: opt(&p.uid, 255),
        source: snake(&p.source),
        confidence: snake(&p.confidence),
        warnings: p.warnings.iter().map(|w| w.name().to_owned()).collect(),
        in_calendar,
    })
}

async fn kept(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    message: &MessageId,
) -> Result<Option<Kept>, NodeError> {
    let path = format!("{PROPOSALS}/{account}/{message}");
    Ok(control
        .get(tenant, &path)
        .await
        .map_err(crate::errors::storage)?
        .and_then(|(b, _)| serde_json::from_slice::<Kept>(&b).ok())
        .filter(|k| k.v == 1))
}

/// One kept proposal of `account`, by id; `None` when this node did not find it there.
pub(crate) async fn find(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    id: &ProposalId,
) -> Result<Option<bento_events::EventProposal>, NodeError> {
    let message = id.message();
    Ok(kept(control, tenant, account, &message)
        .await?
        .and_then(|k| k.proposals.into_iter().find(|p| p.key == id.key())))
}

/// The account's proposals, given the messages tagged with proposals newest first, the `UID`s
/// its calendars hold and what this device dismissed.
pub(crate) async fn list(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    messages: &[MessageId],
    uids: &BTreeSet<String>,
) -> Result<Vec<EventProposal>, NodeError> {
    let dismissed: BTreeSet<String> = control
        .list(tenant, &format!("{DISMISSED}/{account}"), None, 10_000)
        .await
        .map_err(crate::errors::storage)?
        .into_iter()
        .filter_map(|p| p.rsplit('/').next().map(str::to_owned))
        .collect();
    let mut out = Vec::new();
    for message in messages.iter().take(MAX_LISTED) {
        let Some(k) = kept(control, tenant, account, message).await? else {
            continue;
        };
        for p in &k.proposals {
            let Some(id) = ProposalId::of(message, &p.key) else {
                continue;
            };
            if dismissed.contains(id.as_str()) || p.change == bento_events::Change::Cancel {
                continue;
            }
            let in_calendar = uids.contains(&uid_of(p));
            if in_calendar && p.change == bento_events::Change::Add {
                continue;
            }
            if let Some(a) = api_proposal(account, message, p, in_calendar) {
                out.push(a);
            }
        }
    }
    Ok(out)
}

/// Deletes everything this node found or decided about a removed account's proposals.
pub(crate) async fn forget_account(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
) -> Result<(), NodeError> {
    for tree in [
        PROPOSALS,
        DISMISSED,
        ACCEPTED,
        ACCEPTED_BY,
        CANDIDATES_DISMISSED,
    ] {
        let root = format!("{tree}/{account}");
        let prefix = format!("{root}/");
        loop {
            let page = control
                .list(tenant, &root, None, 1000)
                .await
                .map_err(crate::errors::storage)?;
            let mine: Vec<&String> = page.iter().filter(|p| p.starts_with(&prefix)).collect();
            if mine.is_empty() {
                break;
            }
            for path in mine {
                control
                    .delete(tenant, path, Expect::Any)
                    .await
                    .map_err(crate::errors::storage)?;
            }
        }
    }
    Ok(())
}

/// Hides a proposal on this device.
pub(crate) async fn dismiss(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    id: &ProposalId,
) -> Result<bool, NodeError> {
    if find(control, tenant, account, id).await?.is_none() {
        return Ok(false);
    }
    control
        .put(
            tenant,
            &format!("{DISMISSED}/{account}/{id}"),
            Bytes::from_static(b"1"),
            Expect::Any,
        )
        .await
        .map_err(crate::errors::storage)?;
    Ok(true)
}

/// The accept commands this node issued and still waits to hear the outcome of, in memory and
/// at most [`MAX_WATCHED`] (the oldest go first); one forgotten here, or lost with a restart,
/// counts as settled after [`ACCEPT_PENDING_MS`].
#[derive(Default)]
pub(crate) struct Accepts(std::sync::Mutex<std::collections::VecDeque<String>>);

impl Accepts {
    pub(crate) fn watch(&self, command: &str) {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(command.to_owned());
        while q.len() > MAX_WATCHED {
            q.pop_front();
        }
    }

    /// Whether `command` was watched; it is not any more.
    pub(crate) fn take(&self, command: &str) -> bool {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match q.iter().position(|c| c == command) {
            Some(i) => {
                q.remove(i);
                true
            }
            None => false,
        }
    }
}

/// An earlier accept of a proposal or candidate on this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Accept {
    v: u8,
    /// The command it queued.
    pub command: String,
    /// The command was applied, or may have been.
    pub done: bool,
    /// When it was queued, Unix milliseconds.
    pub at: i64,
}

impl Accept {
    /// Whether a repeated accept answers with this one's command instead of queueing again: while
    /// it may still be running, or once settled when what it wrote is there (`visible`). A
    /// command that failed has no record left.
    pub(crate) fn holds(&self, visible: bool, now: i64) -> bool {
        (!self.done && now.saturating_sub(self.at) < ACCEPT_PENDING_MS) || visible
    }

    /// The command as an API id.
    pub(crate) fn id(&self) -> Option<rowboat_api::CommandId> {
        rowboat_api::CommandId::new(self.command.clone()).ok()
    }
}

/// The last accept of `key` (a proposal id, or `card-` and a candidate key) on this node.
pub(crate) async fn accepted(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    key: &str,
) -> Result<Option<Accept>, NodeError> {
    Ok(control
        .get(tenant, &format!("{ACCEPTED}/{account}/{key}"))
        .await
        .map_err(crate::errors::storage)?
        .and_then(|(b, _)| serde_json::from_slice::<Accept>(&b).ok())
        .filter(|a| a.v == 1))
}

/// Records the command an accept of `key` queued at `now`, replacing an earlier one.
pub(crate) async fn record_accept(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    key: &str,
    command: &rowboat_api::CommandId,
    now: i64,
) -> Result<(), NodeError> {
    let record = Accept {
        v: 1,
        command: command.to_string(),
        done: false,
        at: now,
    };
    control
        .put(
            tenant,
            &format!("{ACCEPTED_BY}/{account}/{command}"),
            Bytes::from(key.to_owned()),
            Expect::Any,
        )
        .await
        .map_err(crate::errors::storage)?;
    control
        .put(
            tenant,
            &format!("{ACCEPTED}/{account}/{key}"),
            Bytes::from(serde_json::to_vec(&record).map_err(|_| NodeError::Internal)?),
            Expect::Any,
        )
        .await
        .map_err(crate::errors::storage)?;
    Ok(())
}

/// An accept's command settled: `done` when it was applied or may have been, else its record
/// goes, so the person can accept again. A record a later accept replaced is left alone.
pub(crate) async fn settle_accept(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    command: &str,
    done: bool,
) -> Result<(), NodeError> {
    let by = format!("{ACCEPTED_BY}/{account}/{command}");
    let Some((key, _)) = control
        .get(tenant, &by)
        .await
        .map_err(crate::errors::storage)?
    else {
        return Ok(());
    };
    let key = String::from_utf8(key.to_vec()).map_err(|_| NodeError::Internal)?;
    let path = format!("{ACCEPTED}/{account}/{key}");
    if let Some((bytes, version)) = control
        .get(tenant, &path)
        .await
        .map_err(crate::errors::storage)?
        && let Ok(mut record) = serde_json::from_slice::<Accept>(&bytes)
        && record.command == command
    {
        let written = if done {
            record.done = true;
            control
                .put(
                    tenant,
                    &path,
                    Bytes::from(serde_json::to_vec(&record).map_err(|_| NodeError::Internal)?),
                    Expect::Version(version),
                )
                .await
                .map(|_| ())
        } else {
            control
                .delete(tenant, &path, Expect::Version(version))
                .await
        };
        match written {
            Ok(_) | Err(skein_storage::StorageError::Conflict) => {}
            Err(e) => return Err(crate::errors::storage(e)),
        }
    }
    control
        .delete(tenant, &by, Expect::Any)
        .await
        .map_err(crate::errors::storage)?;
    Ok(())
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn fold(line: &str, out: &mut String) {
    let mut width = 0;
    for c in line.chars() {
        let n = c.len_utf8();
        if width + n > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += n;
    }
    out.push_str("\r\n");
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn utc_stamp(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let s = secs.rem_euclid(86_400);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        s / 3600,
        (s / 60) % 60,
        s % 60
    )
}

fn dt_line(name: &str, t: &bento_events::EventTime) -> String {
    let day = format!("{:04}{:02}{:02}", t.date.year, t.date.month, t.date.day);
    let Some(clock) = t.time else {
        return format!("{name};VALUE=DATE:{day}");
    };
    if let Some(utc) = t.utc {
        return format!("{name}:{}", utc_stamp(utc));
    }
    format!("{name}:{day}T{:02}{:02}00", clock.hour, clock.minute)
}

/// The iCalendar object an accepted proposal is written as: one `VEVENT` with the proposal's
/// title, times, place and a description of the confirmation code and company, every text
/// escaped and folded so nothing in the message can add a property; an all-day end is
/// exclusive (the day after the last day). A time bento fixed in UTC is written in UTC; any
/// other, a named zone included, as floating local time, since the node has no zone database to
/// write the `VTIMEZONE` a `TZID` needs.
pub(crate) fn compose_event(p: &bento_events::EventProposal, now_ms: i64) -> String {
    let mut out = String::new();
    for line in [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Peleda//Node//EN",
        "BEGIN:VEVENT",
    ] {
        fold(line, &mut out);
    }
    fold(&format!("UID:{}", escape(&uid_of(p))), &mut out);
    fold(
        &format!("DTSTAMP:{}", utc_stamp(now_ms.div_euclid(1000))),
        &mut out,
    );
    fold(&dt_line("DTSTART", &p.start), &mut out);
    match (&p.end, p.start.time) {
        (Some(end), _) if end.time.is_some() == p.start.time.is_some() => {
            if p.start.time.is_none() {
                let days = days_from_civil(
                    i64::from(end.date.year),
                    u32::from(end.date.month),
                    u32::from(end.date.day),
                ) + 1;
                let (y, m, d) = civil_from_days(days);
                fold(&format!("DTEND;VALUE=DATE:{y:04}{m:02}{d:02}"), &mut out);
            } else {
                fold(&dt_line("DTEND", end), &mut out);
            }
        }
        (_, None) => {
            let days = days_from_civil(
                i64::from(p.start.date.year),
                u32::from(p.start.date.month),
                u32::from(p.start.date.day),
            ) + 1;
            let (y, m, d) = civil_from_days(days);
            fold(&format!("DTEND;VALUE=DATE:{y:04}{m:02}{d:02}"), &mut out);
        }
        _ => {}
    }
    fold(
        &format!(
            "SUMMARY:{}",
            escape(&display(&p.title, bento_events::MAX_TITLE_CHARS))
        ),
        &mut out,
    );
    let place = match (&p.place, &p.destination) {
        (Some(a), Some(b)) => Some(format!("{} → {}", display(a, 200), display(b, 200))),
        (Some(a), None) => Some(display(a, 200)),
        (None, Some(b)) => Some(display(b, 200)),
        _ => None,
    };
    if let Some(place) = place.filter(|p| !p.is_empty()) {
        fold(&format!("LOCATION:{}", escape(&place)), &mut out);
    }
    let mut notes = Vec::new();
    if let Some(c) = opt(&p.confirmation, 64) {
        notes.push(format!("Confirmation: {c}"));
    }
    if let Some(c) = opt(&p.provider, 200) {
        notes.push(c);
    }
    if !notes.is_empty() {
        fold(
            &format!("DESCRIPTION:{}", escape(&notes.join("\n"))),
            &mut out,
        );
    }
    if p.warnings.contains(&bento_events::Warning::Tentative) {
        fold("STATUS:TENTATIVE", &mut out);
    }
    fold("END:VEVENT", &mut out);
    fold("END:VCALENDAR", &mut out);
    out
}

/// What a contact candidate is built from: the account's recent mail and its cards.
pub(crate) struct Mail {
    /// Recent messages: `From` and its name, recipients, whether sent by the account, whether
    /// the sender was aligned.
    pub messages: Vec<Seen>,
    /// The cards' address sets (lower case).
    pub cards: Vec<Vec<String>>,
}

/// One message as candidates read it.
pub(crate) struct Seen {
    /// `From`, when one address.
    pub from: Option<(String, Option<String>)>,
    /// `To` and `Cc` addresses.
    pub recipients: Vec<String>,
    /// In the account's sent mailbox.
    pub sent: bool,
    /// Tagged [`ALIGNED_TAG`].
    pub aligned: bool,
}

fn email_key(address: &str) -> String {
    format!("email:{address}")
}

/// The candidates of an account's mail, as bento-contacts makes them from per-address counts,
/// leaving out dismissed keys.
pub(crate) fn candidates(
    account: &AccountId,
    own: &str,
    mail: &Mail,
    dismissed: &BTreeSet<String>,
) -> Vec<(ContactCandidate, bento_contacts::Candidate)> {
    let mut by: BTreeMap<String, bento_contacts::Observation> = BTreeMap::new();
    let entry = |by: &mut BTreeMap<String, bento_contacts::Observation>, a: &str| {
        by.entry(a.to_owned()).or_default();
    };
    for m in &mail.messages {
        if m.sent {
            for r in &m.recipients {
                let r = r.to_ascii_lowercase();
                if r == own {
                    continue;
                }
                entry(&mut by, &r);
                if let Some(o) = by.get_mut(&r) {
                    o.from_me = o.from_me.saturating_add(1);
                }
            }
            continue;
        }
        let Some((from, name)) = &m.from else {
            continue;
        };
        let from = from.to_ascii_lowercase();
        if from == own {
            continue;
        }
        entry(&mut by, &from);
        let Some(o) = by.get_mut(&from) else {
            continue;
        };
        if m.aligned {
            o.aligned = o.aligned.saturating_add(1);
        } else {
            o.unaligned = o.unaligned.saturating_add(1);
        }
        if let Some(name) = name
            .as_deref()
            .map(|n| display(n, 200))
            .filter(|n| !n.is_empty())
        {
            if let Some(n) = o.names.iter_mut().find(|n| n.name == name) {
                n.count = n.count.saturating_add(1);
            } else if o.names.len() < bento_contacts::MAX_NAMES {
                o.names.push(bento_contacts::NameCount { name, count: 1 });
            }
        }
    }
    let mut known = Vec::new();
    for card in &mail.cards {
        for a in card {
            if let Some(o) = by.get_mut(a) {
                o.on_card = true;
            }
        }
        for (i, a) in card.iter().enumerate() {
            for b in card.iter().skip(i + 1) {
                known.push((email_key(a), email_key(b)));
            }
        }
    }
    let observations: Vec<bento_contacts::Observation> = by
        .into_iter()
        .take(bento_contacts::MAX_OBSERVATIONS)
        .map(|(address, mut o)| {
            o.address = address;
            o
        })
        .collect();
    let brands = bento::Brands::empty();
    bento_contacts::candidates(&observations, &[], &[], &known, &brands)
        .into_iter()
        .filter(|c| !dismissed.contains(&c.key))
        .filter(|c| rowboat_api::pim::is_candidate_key(&c.key))
        .map(|c| {
            let mut reasons: Vec<String> = c
                .links
                .iter()
                .flat_map(|l| l.reasons.iter().map(|r| r.name().to_owned()))
                .collect();
            reasons.sort();
            reasons.dedup();
            let api = ContactCandidate {
                key: c.key.clone(),
                account: account.clone(),
                addresses: c.addresses.clone(),
                names: c.names.iter().map(|n| display(n, 200)).collect(),
                reasons,
                confidence: snake(&c.confidence),
                role: opt(&c.role, 100),
                organization: opt(&c.organization, 100),
            };
            (api, c)
        })
        .collect()
}

/// The keys this device dismissed for `account`, under the current rules.
pub(crate) async fn dismissed_candidates(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
) -> Result<BTreeSet<String>, NodeError> {
    let version = bento_contacts::version(&bento::Brands::empty());
    let mut out = BTreeSet::new();
    for path in control
        .list(
            tenant,
            &format!("{CANDIDATES_DISMISSED}/{account}"),
            None,
            10_000,
        )
        .await
        .map_err(crate::errors::storage)?
    {
        if let Some((b, _)) = control
            .get(tenant, &path)
            .await
            .map_err(crate::errors::storage)?
            && b.as_ref() == version.as_bytes()
            && let Some(key) = path.rsplit('/').next()
        {
            out.insert(key.to_owned());
        }
    }
    Ok(out)
}

/// Hides a candidate on this device until the rules change.
pub(crate) async fn dismiss_candidate(
    control: &dyn ControlStore,
    tenant: &TenantId,
    account: &AccountId,
    key: &str,
) -> Result<(), NodeError> {
    let version = bento_contacts::version(&bento::Brands::empty());
    control
        .put(
            tenant,
            &format!("{CANDIDATES_DISMISSED}/{account}/{key}"),
            Bytes::from(version),
            Expect::Any,
        )
        .await
        .map_err(crate::errors::storage)?;
    Ok(())
}

/// The vCard an accepted candidate is written as: the most frequent name (or the first
/// address), every address, the organization and role from signatures, a `UID` from the key;
/// every value escaped and folded.
pub(crate) fn compose_card(c: &ContactCandidate) -> String {
    let mut out = String::new();
    fold("BEGIN:VCARD", &mut out);
    fold("VERSION:3.0", &mut out);
    fold(&format!("UID:{}@candidate.peleda.invalid", c.key), &mut out);
    let name = c
        .names
        .first()
        .cloned()
        .unwrap_or_else(|| c.addresses.first().cloned().unwrap_or_default());
    fold(&format!("FN:{}", escape(&name)), &mut out);
    fold("N:;;;;", &mut out);
    for a in &c.addresses {
        fold(&format!("EMAIL;TYPE=INTERNET:{}", escape(a)), &mut out);
    }
    if let Some(o) = &c.organization {
        fold(&format!("ORG:{}", escape(o)), &mut out);
    }
    if let Some(r) = &c.role {
        fold(&format!("TITLE:{}", escape(r)), &mut out);
    }
    fold("END:VCARD", &mut out);
    out
}

/// Checks a composed object with the same framing rules as the app's writes.
pub(crate) fn checked(kind: CollectionKind, object: String) -> Result<Bytes, NodeError> {
    rowboat_api::pim::check_object(kind, object.as_bytes())?;
    Ok(Bytes::from(object))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proposal(title: &str) -> bento_events::EventProposal {
        bento_events::EventProposal {
            kind: bento_events::EventKind::Flight,
            change: bento_events::Change::Add,
            title: title.into(),
            start: bento_events::EventTime {
                date: CalendarDate {
                    year: 2026,
                    month: 12,
                    day: 31,
                },
                time: Some(bento_events::ClockTime { hour: 9, minute: 5 }),
                zone: bento_events::Zone::Named {
                    id: "Europe/Berlin".into(),
                },
                utc: None,
            },
            end: None,
            place: Some("Gate; A, 1".into()),
            destination: None,
            confirmation: Some("ABC123".into()),
            provider: None,
            uid: None,
            sequence: None,
            organizer: None,
            source: bento_events::Source::Text,
            message: "m".into(),
            confidence: bento_events::Confidence::Likely,
            evidence: Vec::new(),
            warnings: Vec::new(),
            key: "0123456789abcdef".into(),
        }
    }

    #[test]
    fn composed_events_pass_the_framing_check_and_never_name_a_zone_they_do_not_define() {
        let ics = compose_event(&proposal("Flight to Lisbon"), 1_796_000_000_000);
        assert!(checked(CollectionKind::Calendar, ics.clone()).is_ok());
        assert!(
            !ics.contains("TZID") || ics.contains("BEGIN:VTIMEZONE"),
            "RFC 5545 3.2.19: every TZID has its VTIMEZONE"
        );
        assert!(ics.contains("DTSTART:20261231T090500\r\n"), "{ics}");
        assert!(ics.contains("UID:0123456789abcdef@proposal.peleda.invalid\r\n"));
        assert!(ics.contains("LOCATION:Gate\\; A\\, 1\r\n"));
        assert!(ics.contains("DESCRIPTION:Confirmation: ABC123\r\n"));
        let mut day = proposal("Stay");
        day.start.time = None;
        day.start.zone = bento_events::Zone::AllDay;
        day.end = Some(bento_events::EventTime {
            date: CalendarDate {
                year: 2027,
                month: 1,
                day: 2,
            },
            time: None,
            zone: bento_events::Zone::AllDay,
            utc: None,
        });
        let ics = compose_event(&day, 0);
        assert!(ics.contains("DTSTART;VALUE=DATE:20261231\r\n"));
        assert!(ics.contains("DTEND;VALUE=DATE:20270103\r\n"));
        let mut utc = proposal("Call");
        utc.start.utc = Some(1_798_675_200);
        assert!(compose_event(&utc, 0).contains("DTSTART:20261231T000000Z\r\n"));
    }

    #[test]
    fn vuln_message_text_never_adds_a_property() {
        let mut p = proposal("Lunch\r\nATTENDEE:mailto:eve@evil.example\r\nEND:VEVENT");
        p.place = Some("Cafe\nORGANIZER:mailto:eve@evil.example".into());
        p.uid = Some("x\r\nMETHOD:REQUEST".into());
        p.start.zone = bento_events::Zone::Named {
            id: "Europe/Berlin:20990101T000000\r\nX".into(),
        };
        let ics = compose_event(&p, 0);
        assert!(checked(CollectionKind::Calendar, ics.clone()).is_ok());
        for line in ics.split("\r\n") {
            assert!(!line.starts_with("ATTENDEE"), "{line}");
            assert!(!line.starts_with("ORGANIZER"), "{line}");
            assert!(!line.starts_with("METHOD"), "{line}");
            assert!(!line.starts_with("END:VEVENT") || line == "END:VEVENT");
        }
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 1);
        assert!(!ics.contains("TZID="));
        let long = compose_event(&proposal(&"é".repeat(150)), 0);
        assert!(long.split("\r\n").all(|l| l.len() <= 76));
    }

    #[test]
    fn vuln_card_values_never_add_a_property() {
        let c = ContactCandidate {
            key: "0123456789abcdef".into(),
            account: AccountId::new(format!("a{}", "b".repeat(26))).unwrap(),
            addresses: vec!["anna@example.com".into(), "a.petrova@example.org".into()],
            names: vec!["Anna\r\nEMAIL:eve@evil.example".into()],
            reasons: vec!["same_name".into()],
            confidence: "possible".into(),
            role: None,
            organization: Some("Example; Inc".into()),
        };
        let vcf = compose_card(&c);
        assert!(checked(CollectionKind::AddressBook, vcf.clone()).is_ok());
        assert_eq!(vcf.matches("\r\nEMAIL").count(), 2);
        assert!(vcf.contains("ORG:Example\\; Inc\r\n"));
        assert_eq!(
            vcf.matches("\r\nN:").count(),
            1,
            "RFC 2426 5: a vCard 3.0 has N"
        );
    }

    #[tokio::test]
    async fn a_removed_account_leaves_nothing_behind() {
        let storage =
            skein_storage::Storage::over(Arc::new(skein_storage_memory::MemoryObjects::new()));
        let control = &*storage.control;
        let tenant = TenantId::new("t").unwrap();
        let account = AccountId::new(format!("a{}", "b".repeat(26))).unwrap();
        let other = AccountId::new(format!("a{}", "c".repeat(26))).unwrap();
        let message = MessageId::new("ab".repeat(32)).unwrap();
        let id = ProposalId::of(&message, "0123456789abcdef").unwrap();
        for a in [&account, &other] {
            let kept = Kept {
                v: 1,
                planner: "1".into(),
                proposals: vec![proposal("Trip")],
            };
            control
                .put(
                    &tenant,
                    &format!("{PROPOSALS}/{a}/{message}"),
                    Bytes::from(serde_json::to_vec(&kept).unwrap()),
                    Expect::Any,
                )
                .await
                .unwrap();
            assert!(dismiss(control, &tenant, a, &id).await.unwrap());
            dismiss_candidate(control, &tenant, a, "0123456789abcdef")
                .await
                .unwrap();
        }
        forget_account(control, &tenant, &account).await.unwrap();
        assert!(
            find(control, &tenant, &account, &id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            dismissed_candidates(control, &tenant, &account)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(find(control, &tenant, &other, &id).await.unwrap().is_some());
        assert_eq!(
            dismissed_candidates(control, &tenant, &other)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn civil_dates_round_trip() {
        for days in [-1, 0, 59, 365, 20_000, 60_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(utc_stamp(0), "19700101T000000Z");
    }

    fn mail(messages: Vec<Seen>, cards: Vec<Vec<String>>) -> Mail {
        Mail { messages, cards }
    }

    fn from(a: &str, name: &str, aligned: bool) -> Seen {
        Seen {
            from: Some((a.into(), Some(name.into()))),
            recipients: vec!["ada@example.com".into()],
            sent: false,
            aligned,
        }
    }

    #[test]
    fn candidates_need_aligned_senders_and_skip_cards_and_dismissals() {
        let account = AccountId::new(format!("a{}", "b".repeat(26))).unwrap();
        let own = "ada@example.com";
        let both = vec![
            from("anna@example.org", "Anna Petrova", true),
            from("a.petrova@example.org", "Anna Petrova", true),
        ];
        let found = candidates(&account, own, &mail(both, vec![]), &BTreeSet::new());
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].0.addresses,
            vec!["a.petrova@example.org", "anna@example.org"]
        );
        let key = found[0].0.key.clone();

        let spoofed = vec![
            from("anna@example.org", "Anna Petrova", true),
            from("a.petrova@evil.example", "Anna Petrova", false),
        ];
        assert!(candidates(&account, own, &mail(spoofed, vec![]), &BTreeSet::new()).is_empty());

        let both = vec![
            from("anna@example.org", "Anna Petrova", true),
            from("a.petrova@example.org", "Anna Petrova", true),
        ];
        let on_card = mail(
            both,
            vec![vec![
                "anna@example.org".into(),
                "a.petrova@example.org".into(),
            ]],
        );
        assert!(candidates(&account, own, &on_card, &BTreeSet::new()).is_empty());
        let both = vec![
            from("anna@example.org", "Anna Petrova", true),
            from("a.petrova@example.org", "Anna Petrova", true),
        ];
        assert!(candidates(&account, own, &mail(both, vec![]), &BTreeSet::from([key])).is_empty());
    }
}
