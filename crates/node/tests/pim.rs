//! Calendars and contacts on one node (docs/PIM.md): the account's CalDAV and CardDAV under its
//! lease, reads from the replica, writes through the owner, invitations from calendars and from
//! mail, and proposals from mail that are never added on their own. Skein's PIM fake stands in
//! for the server; the node runs on a manual clock.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_node::testing::{TestNode, test_node_with_clock};
use skein_core::Flags;
use skein_mail::testing::ServerControl;
use skein_pim::testing::{ADDRESS_BOOK, CALENDAR, FakePim, PimServerControl};

use common::*;

const NOW_MS: i64 = 1_796_000_000_000;

const LUNCH: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VEVENT\r\nUID:lunch-1@example.com\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261203T120000Z\r\nDTEND:20261203T130000Z\r\nSUMMARY:Lunch \u{202e}with Bob\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
const CARD: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:bob-1@example.com\r\nFN:Bob Example\r\nEMAIL:BOB@example.org\r\nTEL:+1 555 0100\r\nEND:VCARD\r\n";
const INVITED: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nBEGIN:VEVENT\r\nUID:visit-9@example.org\r\nDTSTAMP:20261101T000000Z\r\nSEQUENCE:1\r\nDTSTART:20261210T090000Z\r\nDTEND:20261210T100000Z\r\nSUMMARY:Visit\r\nORGANIZER:mailto:bob@example.org\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:ada@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

fn dav() -> PimSetup {
    PimSetup {
        kind: PimKind::Dav,
        calendars: Some("https://dav.example.com/".into()),
        contacts: Some("https://dav.example.com/".into()),
        username: None,
    }
}

fn calendar() -> CollectionId {
    CollectionId::new(CALENDAR).unwrap()
}

fn book() -> CollectionId {
    CollectionId::new(ADDRESS_BOOK).unwrap()
}

async fn node() -> TestNode {
    let clock = rowboat_node::ManualClock::at(NOW_MS);
    test_node_with_clock(0, Arc::new(clock)).await.unwrap()
}

async fn with_calendars(t: &TestNode) -> (AccountId, FakePim) {
    let account = add(t, "ada").await;
    let pim = t.fakes.pim("ada");
    t.node
        .api()
        .set_calendars(&account, Some(dav()), None)
        .await
        .unwrap();
    wait_collections(&*t.node.api(), &account, 2).await;
    (account, pim)
}

fn on_disk(dir: &std::path::Path, needle: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        let path = e.path();
        if path.is_dir() {
            on_disk(&path, needle)
        } else {
            std::fs::read(&path).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
        }
    })
}

async fn wait_collections(api: &dyn NodeApi, account: &AccountId, n: usize) {
    until("collections to sync", || async {
        api.list_collections(account)
            .await
            .is_ok_and(|c| c.len() >= n)
    })
    .await;
}

fn query(account: &AccountId, collection: CollectionId) -> ObjectQuery {
    ObjectQuery {
        account: account.clone(),
        collection,
        range: TimeRange::default(),
        after: None,
        limit: 100,
    }
}

async fn events(api: &dyn NodeApi, account: &AccountId) -> Vec<CalendarEvent> {
    match api.list_events(query(account, calendar())).await {
        Ok(page) => page.items,
        Err(NodeError::NotFound) => Vec::new(),
        Err(e) => panic!("listing events failed: {e:?}"),
    }
}

async fn wait_events(api: &dyn NodeApi, account: &AccountId, n: usize) -> Vec<CalendarEvent> {
    within("events to sync", async {
        loop {
            api.sync_now(Some(account)).await.unwrap();
            let found = events(api, account).await;
            if found.len() == n {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
}

async fn settled(
    t: &TestNode,
    stream: &mut EventStream,
    account: &AccountId,
    command: &CommandId,
) -> CommandOutcome {
    within("the command to settle", async {
        loop {
            t.node.api().sync_now(Some(account)).await.unwrap();
            match tokio::time::timeout(std::time::Duration::from_millis(200), stream.next()).await {
                Ok(Some(NodeEvent::CommandSettled {
                    command: c,
                    outcome,
                    ..
                })) if &c == command => return outcome,
                _ => {}
            }
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calendars_and_contacts_sync_under_the_account_and_read_back() {
    let t = node().await;
    let account = add(&t, "ada").await;
    let pim = t.fakes.pim("ada");
    pim.put(CALENDAR, "lunch.ics", LUNCH.as_bytes()).await;
    pim.put(ADDRESS_BOOK, "bob.vcf", CARD.as_bytes()).await;
    let api = t.node.api();
    assert!(api.list_collections(&account).await.unwrap().is_empty());
    api.set_calendars(&account, Some(dav()), None)
        .await
        .unwrap();
    wait_collections(&*api, &account, 2).await;
    let collections = api.list_collections(&account).await.unwrap();
    assert!(
        collections
            .iter()
            .any(|c| c.kind == CollectionKind::Calendar && c.name == "Work")
    );
    let found = wait_events(&*api, &account, 1).await;
    assert_eq!(found[0].uid.as_deref(), Some("lunch-1@example.com"));
    assert_eq!(
        found[0].summary.as_deref(),
        Some("Lunch with Bob"),
        "display text loses its bidi controls"
    );
    assert_eq!(found[0].start, Some(1_796_299_200_000));
    let contacts = api
        .list_contacts(query(&account, book()))
        .await
        .unwrap()
        .items;
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].emails, vec!["bob@example.org"]);
    let raw = api.object_raw(&found[0].object).await.unwrap();
    assert_eq!(raw.bytes, Bytes::from_static(LUNCH.as_bytes()));
    assert_eq!(raw.content_type, "text/calendar");
    assert_eq!(
        api.list_events(query(&account, book())).await,
        Err(NodeError::NotFound),
        "an address book is not a calendar"
    );
    assert_eq!(
        api.list_events(ObjectQuery {
            limit: 0,
            ..query(&account, calendar())
        })
        .await,
        Err(NodeError::InvalidInput)
    );

    api.set_calendars(&account, None, None).await.unwrap();
    until("the server to be left alone once turned off", || async {
        let before = pim.connects();
        for _ in 0..4 {
            api.sync_now(Some(&account)).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
        pim.connects() == before
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_setup_is_stored_only_after_signing_in() {
    let t = node().await;
    let account = add(&t, "ada").await;
    let api = t.node.api();
    t.fakes.require_pim_password("dav-own-secret-1");
    assert_eq!(
        api.set_calendars(&account, Some(dav()), None).await,
        Err(NodeError::AuthFailed),
        "the mail password does not open these calendars"
    );
    assert_eq!(
        api.set_calendars(
            &account,
            Some(dav()),
            Some(Secret::from_text("wrong-password-12"))
        )
        .await,
        Err(NodeError::AuthFailed)
    );
    assert_eq!(
        api.set_calendars(
            &account,
            Some(PimSetup {
                kind: PimKind::Google,
                ..dav()
            }),
            None
        )
        .await,
        Err(NodeError::Unsupported)
    );
    assert_eq!(
        api.set_calendars(
            &account,
            Some(PimSetup {
                calendars: Some("http://dav.example.com/".into()),
                ..dav()
            }),
            None
        )
        .await,
        Err(NodeError::InvalidInput)
    );
    api.sync_now(Some(&account)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(api.list_collections(&account).await.unwrap().is_empty());
    assert_eq!(
        t.fakes.pim("ada").connects(),
        0,
        "refused sign-ins stored nothing to sync"
    );
    api.set_calendars(
        &account,
        Some(dav()),
        Some(Secret::from_text("dav-own-secret-1")),
    )
    .await
    .unwrap();
    wait_collections(&*api, &account, 2).await;
    assert!(
        !on_disk(t.dir.path(), b"dav-own-secret-1"),
        "the calendars' password is sealed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_setup_keeps_what_changed_while_it_signed_in() {
    let t = node().await;
    let account = add(&t, "ada").await;
    let api = t.node.api();
    let gate = t.fakes.hold_pim_sign_ins();
    let setting = {
        let (api, account) = (api.clone(), account.clone());
        tokio::spawn(async move { api.set_calendars(&account, Some(dav()), None).await })
    };
    until("the sign-in to wait", || async { gate.waiting() > 0 }).await;
    api.update_account(
        &account,
        AccountPatch {
            paused: Some(true),
            ..AccountPatch::default()
        },
    )
    .await
    .unwrap();
    gate.open();
    setting.await.unwrap().unwrap();
    let info = api
        .list_accounts()
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.id == account)
        .unwrap();
    assert!(info.paused, "the pause made during the sign-in stays");
    wait_collections(&*api, &account, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_setup_never_brings_back_an_account_removed_while_it_signed_in() {
    let t = node().await;
    let account = add(&t, "ada").await;
    let api = t.node.api();
    let gate = t.fakes.hold_pim_sign_ins();
    let setting = {
        let (api, account) = (api.clone(), account.clone());
        tokio::spawn(async move { api.set_calendars(&account, Some(dav()), None).await })
    };
    until("the sign-in to wait", || async { gate.waiting() > 0 }).await;
    api.remove_account(&account).await.unwrap();
    gate.open();
    assert!(setting.await.unwrap().is_err());
    assert!(
        api.list_accounts()
            .await
            .unwrap()
            .iter()
            .all(|a| a.id != account),
        "the removed account stays removed"
    );
    api.sync_now(None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        t.fakes.pim("ada").connects() <= 1,
        "nothing syncs the removed account's calendars"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_go_through_the_owner_and_hostile_objects_never_leave() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    let api = t.node.api();
    let mut stream = api.events();
    let write = PutObject {
        account: account.clone(),
        collection: calendar(),
        item: None,
        if_version: None,
        notify: false,
    };
    let command = api
        .put_object(write.clone(), Bytes::from_static(LUNCH.as_bytes()))
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let found = wait_events(&*api, &account, 1).await;
    assert_eq!(pim.contents(CALENDAR).await.len(), 1);

    let writes = pim.writes();
    let hostile = [
        LUNCH.replace("VERSION:2.0", "METHOD:REQUEST"),
        LUNCH.replace(
            "SUMMARY:",
            "SUMMARY:x\rATTENDEE:mailto:eve@evil.example\r\nX-A:",
        ),
        LUNCH.replace("END:VEVENT\r\n", ""),
        CARD.to_owned(),
        format!("{LUNCH}{LUNCH}"),
        LUNCH.replace(
            "SUMMARY:",
            &format!("X-PAD:{}\r\nSUMMARY:", "p".repeat(1 << 20)),
        ),
        LUNCH.replace("SUMMARY:", "SUMMARY:\u{0}"),
    ];
    for object in hostile {
        assert_eq!(
            api.put_object(write.clone(), Bytes::from(object)).await,
            Err(NodeError::InvalidInput)
        );
    }
    assert_eq!(
        api.put_object(
            PutObject {
                collection: book(),
                ..write.clone()
            },
            Bytes::from_static(LUNCH.as_bytes())
        )
        .await,
        Err(NodeError::InvalidInput),
        "an event never goes to an address book"
    );
    assert_eq!(
        api.put_object(
            PutObject {
                collection: CollectionId::new("/calendars/eve/").unwrap(),
                ..write.clone()
            },
            Bytes::from_static(LUNCH.as_bytes())
        )
        .await,
        Err(NodeError::NotFound)
    );
    assert_eq!(
        api.put_object(
            PutObject {
                item: Some(ItemId::new("/calendars/ada/work/nope.ics").unwrap()),
                ..write.clone()
            },
            Bytes::from_static(LUNCH.as_bytes())
        )
        .await,
        Err(NodeError::NotFound)
    );
    assert_eq!(pim.writes(), writes, "nothing hostile reached the server");

    let stale = api
        .delete_object(&found[0].object, Some("\"999\"".into()), false)
        .await
        .unwrap();
    assert!(matches!(
        settled(&t, &mut stream, &account, &stale).await,
        CommandOutcome::Conflict
    ));
    let gone = api
        .delete_object(&found[0].object, found[0].version.clone(), false)
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &gone).await,
        CommandOutcome::Applied
    );
    wait_events(&*api, &account, 0).await;
    assert!(pim.contents(CALENDAR).await.is_empty());

    pim.set_read_only(CALENDAR, true);
    until("the calendar to turn read-only", || async {
        api.sync_now(Some(&account)).await.unwrap();
        api.list_collections(&account)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == calendar() && c.read_only)
    })
    .await;
    assert_eq!(
        api.put_object(write, Bytes::from_static(LUNCH.as_bytes()))
            .await,
        Err(NodeError::Forbidden)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_in_a_calendar_is_answered_from_the_account() {
    let t = node().await;
    let account = add(&t, "ada").await;
    let pim = t.fakes.pim("ada");
    pim.set_addresses(&["ada@example.com"]);
    pim.put(CALENDAR, "visit.ics", INVITED.as_bytes()).await;
    let api = t.node.api();
    let mut stream = api.events();
    api.set_calendars(&account, Some(dav()), None)
        .await
        .unwrap();
    let found = wait_events(&*api, &account, 1).await;
    assert_eq!(
        api.respond_event(
            &found[0].object,
            InvitationAnswer::Accepted,
            Some("\u{7}".into())
        )
        .await,
        Err(NodeError::InvalidInput)
    );
    let command = api
        .respond_event(&found[0].object, InvitationAnswer::Accepted, None)
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let held = pim.contents(CALENDAR).await;
    let held = String::from_utf8(held[0].to_vec()).unwrap();
    assert!(held.contains("PARTSTAT=ACCEPTED"), "{held}");
    let sent = t.fakes.sender().deliveries();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].recipients, vec!["bob@example.org"]);
    let reply = skein_itip::imip::find(&sent[0].bytes).expect("an iMIP reply");
    assert!(String::from_utf8_lossy(&reply.calendar).contains("PARTSTAT=ACCEPTED"));
}

fn invitation_mail(n: usize, uid: &str, auth: Option<&str>) -> Vec<u8> {
    revised_invitation(n, uid, auth, 0, "090000")
}

fn revised_invitation(
    n: usize,
    uid: &str,
    auth: Option<&str>,
    sequence: u32,
    start: &str,
) -> Vec<u8> {
    let mut m = String::new();
    if let Some(a) = auth {
        m.push_str(&format!("Authentication-Results: {a}\r\n"));
        m.push_str("DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=s1; h=from:to:subject; bh=AAAA; b=AAAA\r\n");
    }
    m.push_str(&format!(
        "From: Bob Example <bob@example.org>\r\nTo: ada@example.com\r\nSubject: Invitation: Visit {n}\r\nMessage-ID: <inv{n}@example.org>\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b{n}\"\r\n\r\n--b{n}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nYou are invited to a visit.\r\n--b{n}\r\nContent-Type: text/calendar; charset=utf-8; method=REQUEST\r\nContent-Disposition: attachment; filename=invite.ics\r\n\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nSEQUENCE:{sequence}\r\nDTSTART:20261210T{start}Z\r\nDTEND:20261210T235900Z\r\nSUMMARY:Visit {n}\r\nLOCATION:Office\r\nORGANIZER;CN=Bob:mailto:bob@example.org\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:ada@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n--b{n}--\r\n"
    ));
    m.into_bytes()
}

const ALIGNED: &str = "mx.example.com; dkim=pass header.d=example.org; spf=pass smtp.mailfrom=example.org; dmarc=pass header.from=example.org";

async fn message_with_subject(api: &dyn NodeApi, account: &AccountId, subject: &str) -> MessageId {
    within("the message to sync", async {
        loop {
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
            if let Some(e) = page
                .items
                .into_iter()
                .find(|e| e.subject.as_deref() == Some(subject))
            {
                return e.id;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_by_mail_is_answered_from_its_decoded_calendar_part() {
    let t = node().await;
    let server = t.fakes.server("ada");
    server
        .add(
            "INBOX",
            &invitation_mail(1, "visit-1@example.org", None),
            Flags::default(),
        )
        .await;
    server
        .add("INBOX", &message(2, "Plain note"), Flags::default())
        .await;
    let account = add(&t, "ada").await;
    let api = t.node.api();
    let mut stream = api.events();
    let invite = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    let plain = message_with_subject(&*api, &account, "Plain note").await;
    assert_eq!(
        api.respond_invitation(&account, &plain, InvitationAnswer::Accepted, None)
            .await,
        Err(NodeError::NotFound)
    );
    let command = api
        .respond_invitation(
            &account,
            &invite,
            InvitationAnswer::Declined,
            Some("Away".into()),
        )
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let sent = t.fakes.sender().deliveries();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].mail_from, "ada@example.com");
    assert_eq!(sent[0].recipients, vec!["bob@example.org"]);
    let reply = skein_itip::imip::find(&sent[0].bytes).expect("an iMIP reply");
    let text = String::from_utf8_lossy(&reply.calendar).into_owned();
    assert!(text.contains("METHOD:REPLY"));
    assert!(text.contains("PARTSTAT=DECLINED"));
    assert!(text.contains("visit-1@example.org"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_proposals_come_only_from_authenticated_senders_and_wait_for_the_person() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    let server = t.fakes.server("ada");
    server
        .add(
            "INBOX",
            &invitation_mail(1, "visit-1@example.org", Some(ALIGNED)),
            Flags::default(),
        )
        .await;
    server
        .add(
            "INBOX",
            &invitation_mail(
                2,
                "visit-2@example.org",
                Some(&ALIGNED.replace("mx.example.com", "mx.evil.example")),
            ),
            Flags::default(),
        )
        .await;
    server
        .add(
            "INBOX",
            &invitation_mail(3, "visit-3@example.org", None),
            Flags::default(),
        )
        .await;
    let api = t.node.api();
    let mut stream = api.events();
    let first = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    message_with_subject(&*api, &account, "Invitation: Visit 2").await;
    let third = message_with_subject(&*api, &account, "Invitation: Visit 3").await;
    let proposals = within("the proposal", async {
        loop {
            let p = api.event_proposals(Some(&account)).await.unwrap();
            if !p.is_empty() {
                return p;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert_eq!(
        proposals.len(),
        1,
        "only the aligned sender's: {proposals:?}"
    );
    let p = &proposals[0];
    assert_eq!(p.message, first);
    assert_eq!(p.uid.as_deref(), Some("visit-1@example.org"));
    assert_eq!(p.source, "invitation");
    assert!(!p.in_calendar);
    assert!(
        pim.contents(CALENDAR).await.is_empty(),
        "never added on its own"
    );
    let detail = api.get_message(&account, &first).await.unwrap();
    assert!(
        detail
            .envelope
            .tags
            .iter()
            .any(|t| t.as_str() == "sender.aligned")
    );
    let other = api.get_message(&account, &third).await.unwrap();
    assert!(
        !other
            .envelope
            .tags
            .iter()
            .any(|t| t.as_str() == "sender.aligned")
    );

    let forged = ProposalId::of(&third, p.id.key()).unwrap();
    assert_eq!(
        api.accept_event_proposal(&account, &forged, &calendar())
            .await,
        Err(NodeError::NotFound),
        "a key moved onto another message is not a proposal"
    );
    let random = ProposalId::of(&first, "00000000deadbeef").unwrap();
    assert_eq!(
        api.accept_event_proposal(&account, &random, &calendar())
            .await,
        Err(NodeError::NotFound)
    );
    assert_eq!(
        api.accept_event_proposal(&account, &p.id, &book()).await,
        Err(NodeError::NotFound)
    );
    let other_account = {
        t.fakes.server("bob");
        add(&t, "bob").await
    };
    assert_eq!(
        api.accept_event_proposal(&other_account, &p.id, &calendar())
            .await,
        Err(NodeError::NotFound),
        "a proposal of one account is not another's"
    );

    let command = api
        .accept_event_proposal(&account, &p.id, &calendar())
        .await
        .unwrap();
    assert_eq!(
        api.accept_event_proposal(&account, &p.id, &calendar())
            .await
            .unwrap(),
        command,
        "accepting twice queues one write"
    );
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let held = pim.contents(CALENDAR).await;
    assert_eq!(held.len(), 1);
    let held = String::from_utf8(held[0].to_vec()).unwrap();
    assert!(held.contains("UID:visit-1@example.org\r\n"));
    assert!(held.contains("DTSTART:20261210T090000Z\r\n"));
    assert!(!held.contains("METHOD"));
    wait_events(&*api, &account, 1).await;
    until("the accepted proposal to leave the list", || async {
        api.event_proposals(Some(&account))
            .await
            .unwrap()
            .is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dismissed_proposal_stays_hidden() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    t.fakes
        .server("ada")
        .add(
            "INBOX",
            &invitation_mail(1, "visit-1@example.org", Some(ALIGNED)),
            Flags::default(),
        )
        .await;
    let api = t.node.api();
    let p = within("the proposal", async {
        loop {
            let p = api.event_proposals(None).await.unwrap();
            if let Some(p) = p.into_iter().next() {
                return p;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(api.dismiss_event_proposal(&account, &p.id).await.unwrap());
    assert!(
        api.event_proposals(Some(&account))
            .await
            .unwrap()
            .is_empty()
    );
    let unknown = ProposalId::of(&p.message, "00000000deadbeef").unwrap();
    assert!(
        !api.dismiss_event_proposal(&account, &unknown)
            .await
            .unwrap()
    );
    assert!(pim.contents(CALENDAR).await.is_empty());
}

fn personal(n: usize, from: &str, name: &str, auth: Option<&str>) -> Vec<u8> {
    let mut m = String::new();
    if let Some(a) = auth {
        m.push_str(&format!("Authentication-Results: {a}\r\n"));
    }
    m.push_str(&format!(
        "From: {name} <{from}>\r\nTo: ada@example.com\r\nSubject: Hello {n}\r\nMessage-ID: <p{n}@example.org>\r\nDate: Mon, 30 Nov 2026 10:{:02}:00 +0000\r\n\r\nSee you soon.\r\n",
        n % 60
    ));
    m.into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contact_candidates_join_only_authenticated_addresses_and_wait_for_the_person() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    let server = t.fakes.server("ada");
    let auth =
        |d: &str| format!("mx.example.com; dkim=pass header.d={d}; dmarc=pass header.from={d}");
    server
        .add(
            "INBOX",
            &personal(
                1,
                "anna@example.org",
                "Anna Petrova",
                Some(&auth("example.org")),
            ),
            Flags::default(),
        )
        .await;
    server
        .add(
            "INBOX",
            &personal(
                2,
                "a.petrova@example.org",
                "Anna Petrova",
                Some(&auth("example.org")),
            ),
            Flags::default(),
        )
        .await;
    server
        .add(
            "INBOX",
            &personal(3, "anna.petrova@evil.example", "Anna Petrova", None),
            Flags::default(),
        )
        .await;
    let api = t.node.api();
    let mut stream = api.events();
    for n in 1..=3 {
        message_with_subject(&*api, &account, &format!("Hello {n}")).await;
    }
    let found = api.contact_candidates(&account).await.unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0].addresses,
        vec!["a.petrova@example.org", "anna@example.org"]
    );
    assert!(
        pim.contents(ADDRESS_BOOK).await.is_empty(),
        "never added on its own"
    );
    assert_eq!(
        api.accept_contact_candidate(&account, "00000000deadbeef", &book())
            .await,
        Err(NodeError::NotFound)
    );
    assert_eq!(
        api.accept_contact_candidate(&account, "../../x", &book())
            .await,
        Err(NodeError::InvalidInput)
    );
    assert_eq!(
        api.accept_contact_candidate(&account, &found[0].key, &calendar())
            .await,
        Err(NodeError::NotFound)
    );
    let command = api
        .accept_contact_candidate(&account, &found[0].key, &book())
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let held = pim.contents(ADDRESS_BOOK).await;
    assert_eq!(held.len(), 1);
    let held = String::from_utf8(held[0].to_vec()).unwrap();
    assert!(held.contains("FN:Anna Petrova\r\n"));
    assert!(held.contains("anna@example.org") && held.contains("a.petrova@example.org"));
    assert!(!held.contains("evil.example"));
    until("the kept candidate to leave the list", || async {
        api.sync_now(Some(&account)).await.unwrap();
        api.contact_candidates(&account).await.unwrap().is_empty()
    })
    .await;
    assert!(
        !api.dismiss_contact_candidate(&account, &found[0].key)
            .await
            .unwrap()
    );
}

async fn proposal_of(api: &dyn NodeApi, account: &AccountId, message: &MessageId) -> EventProposal {
    within("the proposal", async {
        loop {
            let found = api
                .event_proposals(Some(account))
                .await
                .unwrap()
                .into_iter()
                .find(|p| &p.message == message);
            if let Some(p) = found {
                return p;
            }
            api.sync_now(Some(account)).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_proposal_replaces_the_accepted_event() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    let server = t.fakes.server("ada");
    server
        .add(
            "INBOX",
            &invitation_mail(1, "visit-1@example.org", Some(ALIGNED)),
            Flags::default(),
        )
        .await;
    let api = t.node.api();
    let mut stream = api.events();
    let first = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    let p = proposal_of(&*api, &account, &first).await;
    let added = api
        .accept_event_proposal(&account, &p.id, &calendar())
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &added).await,
        CommandOutcome::Applied
    );
    wait_events(&*api, &account, 1).await;
    server
        .add(
            "INBOX",
            &revised_invitation(2, "visit-1@example.org", Some(ALIGNED), 1, "110000"),
            Flags::default(),
        )
        .await;
    let second = message_with_subject(&*api, &account, "Invitation: Visit 2").await;
    let update = proposal_of(&*api, &account, &second).await;
    assert_eq!(update.change, "update");
    assert!(update.in_calendar);
    let replaced = api
        .accept_event_proposal(&account, &update.id, &calendar())
        .await
        .unwrap();
    assert_ne!(
        replaced, added,
        "the update is written, not the first accept answered"
    );
    assert_eq!(
        settled(&t, &mut stream, &account, &replaced).await,
        CommandOutcome::Applied
    );
    let held = pim.contents(CALENDAR).await;
    assert_eq!(held.len(), 1, "one event with the UID");
    let held = String::from_utf8(held[0].to_vec()).unwrap();
    assert!(held.contains("UID:visit-1@example.org\r\n"));
    assert!(held.contains("DTSTART:20261210T110000Z\r\n"), "{held}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_accept_can_be_accepted_again() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    t.fakes
        .server("ada")
        .add(
            "INBOX",
            &invitation_mail(1, "visit-1@example.org", Some(ALIGNED)),
            Flags::default(),
        )
        .await;
    let api = t.node.api();
    let mut stream = api.events();
    let first = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    let p = proposal_of(&*api, &account, &first).await;
    let refused = loop {
        pim.set_read_only(CALENDAR, true);
        match api
            .accept_event_proposal(&account, &p.id, &calendar())
            .await
        {
            Ok(command) => break command,
            Err(NodeError::Forbidden) => {
                pim.set_read_only(CALENDAR, false);
                until("the calendar to be writable again", || async {
                    api.sync_now(Some(&account)).await.unwrap();
                    api.list_collections(&account)
                        .await
                        .unwrap()
                        .iter()
                        .any(|c| c.id == calendar() && !c.read_only)
                })
                .await;
            }
            Err(e) => panic!("{e:?}"),
        }
    };
    assert!(matches!(
        settled(&t, &mut stream, &account, &refused).await,
        CommandOutcome::Failed { .. }
    ));
    pim.set_read_only(CALENDAR, false);
    until("the calendar to be writable again", || async {
        api.sync_now(Some(&account)).await.unwrap();
        api.list_collections(&account)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == calendar() && !c.read_only)
    })
    .await;
    let again = within("a second accept", async {
        loop {
            let c = api
                .accept_event_proposal(&account, &p.id, &calendar())
                .await
                .unwrap();
            if c != refused {
                return c;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert_eq!(
        settled(&t, &mut stream, &account, &again).await,
        CommandOutcome::Applied
    );
    assert_eq!(pim.contents(CALENDAR).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accepted_event_deleted_later_can_be_accepted_again() {
    let t = node().await;
    let (account, pim) = with_calendars(&t).await;
    t.fakes
        .server("ada")
        .add(
            "INBOX",
            &invitation_mail(1, "visit-1@example.org", Some(ALIGNED)),
            Flags::default(),
        )
        .await;
    let api = t.node.api();
    let mut stream = api.events();
    let first = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    let p = proposal_of(&*api, &account, &first).await;
    let added = api
        .accept_event_proposal(&account, &p.id, &calendar())
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &added).await,
        CommandOutcome::Applied
    );
    let held = wait_events(&*api, &account, 1).await;
    let name = held[0]
        .object
        .item
        .as_str()
        .strip_prefix(CALENDAR)
        .unwrap()
        .to_owned();
    pim.remove(CALENDAR, &name).await;
    wait_events(&*api, &account, 0).await;
    let back = proposal_of(&*api, &account, &first).await;
    let again = within("the accept to be written again", async {
        loop {
            let c = api
                .accept_event_proposal(&account, &back.id, &calendar())
                .await
                .unwrap();
            if c != added {
                return c;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await;
    assert_eq!(
        settled(&t, &mut stream, &account, &again).await,
        CommandOutcome::Applied
    );
    assert_eq!(pim.contents(CALENDAR).await.len(), 1);
}

fn calendar_mail(n: usize, parts: &[(&str, &str)]) -> Vec<u8> {
    let mut m = format!(
        "From: Bob Example <bob@example.org>\r\nTo: ada@example.com\r\nSubject: Invitation: Visit {n}\r\nMessage-ID: <cal{n}@example.org>\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b{n}\"\r\n\r\n--b{n}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nYou are invited.\r\n"
    );
    for (head, body) in parts {
        m.push_str(&format!("--b{n}\r\n{head}\r\n\r\n{body}"));
    }
    m.push_str(&format!("--b{n}--\r\n"));
    m.into_bytes()
}

fn request(component: &str, uid: &str, organizer: &str, attendee: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\nMETHOD:REQUEST\r\nBEGIN:{component}\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261210T090000Z\r\nSUMMARY:Visit\r\nORGANIZER:mailto:{organizer}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{attendee}\r\nEND:{component}\r\nEND:VCALENDAR\r\n"
    )
}

const CALENDAR_PART: &str = "Content-Type: text/calendar; charset=utf-8; method=REQUEST";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vuln_an_invitation_is_answered_from_the_part_the_facts_were_read_from() {
    let t = node().await;
    let server = t.fakes.server("ada");
    let todo = request(
        "VTODO",
        "chore-1@evil.example",
        "eve@evil.example",
        "ada@example.com",
    );
    let event = request(
        "VEVENT",
        "visit-1@example.org",
        "bob@example.org",
        "ada@example.com",
    );
    server
        .add(
            "INBOX",
            &calendar_mail(1, &[(CALENDAR_PART, &todo), (CALENDAR_PART, &event)]),
            Flags::default(),
        )
        .await;
    let attached = request(
        "VEVENT",
        "visit-2@example.org",
        "bob@example.org",
        "ada@example.com",
    );
    server
        .add(
            "INBOX",
            &calendar_mail(
                2,
                &[(
                    "Content-Type: application/octet-stream; name=invite.ics\r\nContent-Disposition: attachment; filename=invite.ics",
                    &attached,
                )],
            ),
            Flags::default(),
        )
        .await;
    let account = add(&t, "ada").await;
    let api = t.node.api();
    let mut stream = api.events();
    let mixed = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    let command = api
        .respond_invitation(&account, &mixed, InvitationAnswer::Accepted, None)
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let octet = message_with_subject(&*api, &account, "Invitation: Visit 2").await;
    let command = api
        .respond_invitation(&account, &octet, InvitationAnswer::Tentative, None)
        .await
        .unwrap();
    assert_eq!(
        settled(&t, &mut stream, &account, &command).await,
        CommandOutcome::Applied
    );
    let sent = t.fakes.sender().deliveries();
    assert_eq!(sent.len(), 2);
    for (delivery, uid) in sent
        .iter()
        .zip(["visit-1@example.org", "visit-2@example.org"])
    {
        assert_eq!(delivery.recipients, vec!["bob@example.org"]);
        let reply = skein_itip::imip::find(&delivery.bytes).expect("an iMIP reply");
        let text = String::from_utf8_lossy(&reply.calendar).into_owned();
        assert!(text.contains(uid), "{text}");
        assert!(!text.contains("evil.example"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_to_another_address_is_refused_before_anything_is_queued() {
    let t = node().await;
    let server = t.fakes.server("ada");
    let event = request(
        "VEVENT",
        "visit-1@example.org",
        "bob@example.org",
        "ada-alias@relay.example.net",
    );
    server
        .add(
            "INBOX",
            &calendar_mail(1, &[(CALENDAR_PART, &event)]),
            Flags::default(),
        )
        .await;
    let account = add(&t, "ada").await;
    let api = t.node.api();
    let invite = message_with_subject(&*api, &account, "Invitation: Visit 1").await;
    assert_eq!(
        api.respond_invitation(&account, &invite, InvitationAnswer::Accepted, None)
            .await,
        Err(NodeError::NotFound)
    );
    api.sync_now(Some(&account)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(t.fakes.sender().deliveries().is_empty());
}
