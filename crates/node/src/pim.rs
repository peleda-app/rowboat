//! Calendars and contacts (docs/PIM.md): the account's PIM provider set up under the same record
//! and lease as its mail, reads from this node's replica, writes queued through the owner, and
//! answers to invitations.

use std::collections::BTreeSet;

use bytes::Bytes;
use rinse_mail::{ContentLimits, PartRequest, verify_rendered};
use rowboat_api::pim::{self as api_pim, MAX_OBJECT_PAGE};
use rowboat_api::*;
use skein_core::{BlobHash, CommandBody, ItemRef, PartStat};
use skein_view::{CollectionRow, ObjectInCollection, Range};

use crate::api::{Api, db, skein_id};
use crate::errors;
use crate::parser::ContentParser;
use crate::proposals;

fn display(text: &str, max: usize) -> String {
    rinse_text::normalize_line(text, max).text
}

fn opt(text: Option<String>, max: usize) -> Option<String> {
    text.map(|t| display(&t, max)).filter(|t| !t.is_empty())
}

fn color_ok(c: &str) -> bool {
    (c.len() == 7 || c.len() == 9)
        && c.starts_with('#')
        && c.bytes().skip(1).all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn kind_of(row: &CollectionRow) -> Option<CollectionKind> {
    match row.kind.as_str() {
        "calendar" => Some(CollectionKind::Calendar),
        "address_book" => Some(CollectionKind::AddressBook),
        _ => None,
    }
}

fn answer(a: InvitationAnswer) -> PartStat {
    match a {
        InvitationAnswer::Accepted => PartStat::Accepted,
        InvitationAnswer::Declined => PartStat::Declined,
        InvitationAnswer::Tentative => PartStat::Tentative,
    }
}

fn addresses(list: Vec<String>) -> Vec<String> {
    list.into_iter()
        .map(|a| display(&a, MAX_ADDRESS))
        .filter(|a| !a.is_empty())
        .collect()
}

fn version(v: Option<String>) -> Option<String> {
    v.filter(|v| api_pim::check_version(v).is_ok())
}

fn object_ref(account: &AccountId, collection: &CollectionId, item: &str) -> Option<ObjectRef> {
    Some(ObjectRef {
        account: account.clone(),
        collection: collection.clone(),
        item: ItemId::new(item).ok()?,
    })
}

fn event(
    account: &AccountId,
    collection: &CollectionId,
    o: ObjectInCollection,
) -> Option<CalendarEvent> {
    let f = o.object.fields;
    Some(CalendarEvent {
        object: object_ref(account, collection, &o.item)?,
        version: version(o.version),
        kind: if f.kind == "task" { "task" } else { "event" }.to_owned(),
        uid: opt(f.uid, 255),
        summary: opt(f.summary, 1000),
        start: f.start,
        end: f.end,
        all_day: f.all_day,
        time_zone: opt(f.tzid, 64),
        recurring: f.recurring,
        status: opt(f.status, 32),
        organizer: opt(f.organizer, MAX_ADDRESS),
        attendees: addresses(f.attendees),
        available: o.object.available,
    })
}

fn card(
    account: &AccountId,
    collection: &CollectionId,
    o: ObjectInCollection,
) -> Option<ContactCard> {
    let f = o.object.fields;
    Some(ContactCard {
        object: object_ref(account, collection, &o.item)?,
        version: version(o.version),
        uid: opt(f.uid, 255),
        full_name: opt(f.full_name, 200),
        emails: addresses(f.emails),
        phones: f
            .phones
            .into_iter()
            .map(|p| display(&p, 64))
            .filter(|p| !p.is_empty())
            .collect(),
        organization: opt(f.org, 200),
        available: o.object.available,
    })
}

impl Api {
    pub(crate) async fn pim_set(
        &self,
        account: &AccountId,
        setup: Option<PimSetup>,
        secret: Option<Secret>,
    ) -> Result<(), NodeError> {
        self.unlocked()?;
        let meta = self.meta_for(account, Some(CommandClass::PimSetup)).await?;
        if meta.owner.is_some() {
            return Err(NodeError::Unavailable);
        }
        if let Some(s) = &setup {
            api_pim::check_setup(s)?;
            if matches!(s.kind, PimKind::Google | PimKind::Graph) {
                return Err(NodeError::Unsupported);
            }
        }
        if let Some(s) = &secret {
            check::password(s)?;
        }
        let core = self.core();
        let id = skein_id(account)?;
        let settings = match setup {
            None => None,
            Some(setup) => {
                let record = core
                    .accounts
                    .get(&core.tenant, &id)
                    .await
                    .map_err(|_| NodeError::Storage)?
                    .ok_or(NodeError::NotFound)?;
                let settings = crate::providers::pim_settings(&setup, secret.is_some());
                let password = match &secret {
                    Some(s) => s.expose_str().ok_or(NodeError::InvalidInput)?.to_owned(),
                    None => core
                        .accounts
                        .password(&core.tenant, &id)
                        .await
                        .map_err(|_| NodeError::Storage)?
                        .ok_or(NodeError::AuthFailed)?,
                };
                crate::providers::pim_sign_in(
                    &core.providers,
                    &core.tenant,
                    &record,
                    &settings,
                    password,
                )
                .await?;
                Some(settings)
            }
        };
        if let Some(s) = &secret {
            core.accounts
                .set_pim_password(
                    &core.tenant,
                    &id,
                    s.expose_str().ok_or(NodeError::InvalidInput)?,
                )
                .await
                .map_err(|_| NodeError::Storage)?;
        }
        let mut tries = 0;
        loop {
            let current = match crate::api::meta_of(core, account).await {
                Some(m) if !m.removing => core
                    .accounts
                    .get_versioned(&core.tenant, &id)
                    .await
                    .map_err(|_| NodeError::Storage)?,
                _ => None,
            };
            let Some((mut record, version)) = current else {
                if secret.is_some() {
                    let _ = core.accounts.clear_pim_password(&core.tenant, &id).await;
                }
                return Err(NodeError::NotFound);
            };
            record.pim.clone_from(&settings);
            match core.accounts.replace(&core.tenant, &record, version).await {
                Ok(()) => break,
                Err(skein_accounts::AccountError::Conflict) if tries < 8 => tries += 1,
                Err(skein_accounts::AccountError::Conflict) => return Err(NodeError::Unavailable),
                Err(_) => return Err(NodeError::Storage),
            }
        }
        if secret.is_none() {
            core.accounts
                .clear_pim_password(&core.tenant, &id)
                .await
                .map_err(|_| NodeError::Storage)?;
        }
        self.wake(account);
        core.hub.send(NodeEvent::AccountsChanged);
        Ok(())
    }

    async fn collection_rows(&self, account: &AccountId) -> Result<Vec<CollectionRow>, NodeError> {
        let name = account.to_string();
        db(&self.core().store, move |s| s.collections(&name)).await
    }

    pub(crate) async fn pim_collections(
        &self,
        account: &AccountId,
    ) -> Result<Vec<CollectionSummary>, NodeError> {
        self.unlocked()?;
        self.meta_for(account, None).await?;
        Ok(self
            .collection_rows(account)
            .await?
            .into_iter()
            .filter(|r| r.role.as_deref() != Some("schedule_inbox"))
            .filter_map(|r| {
                Some(CollectionSummary {
                    account: account.clone(),
                    kind: kind_of(&r)?,
                    id: CollectionId::new(r.id).ok()?,
                    name: display(&r.name, 200),
                    color: r.color.filter(|c| color_ok(c)),
                    read_only: r.read_only,
                    count: r.count,
                })
            })
            .collect())
    }

    /// The kind of one of the account's collections; `NotFound` when it has none by that id.
    pub(crate) async fn collection_kind(
        &self,
        account: &AccountId,
        collection: &CollectionId,
    ) -> Result<(CollectionKind, bool), NodeError> {
        self.collection_rows(account)
            .await?
            .into_iter()
            .find(|r| r.id == collection.as_str())
            .and_then(|r| Some((kind_of(&r)?, r.read_only)))
            .ok_or(NodeError::NotFound)
    }

    async fn objects(
        &self,
        query: &ObjectQuery,
        want: CollectionKind,
    ) -> Result<(Vec<ObjectInCollection>, Option<ItemId>), NodeError> {
        self.unlocked()?;
        if query.limit == 0 || query.limit as usize > MAX_OBJECT_PAGE {
            return Err(NodeError::InvalidInput);
        }
        self.meta_for(&query.account, None).await?;
        if self
            .collection_kind(&query.account, &query.collection)
            .await?
            .0
            != want
        {
            return Err(NodeError::NotFound);
        }
        let limit = query.limit as usize;
        let (name, collection) = (query.account.to_string(), query.collection.to_string());
        let after = query.after.as_ref().map(|a| a.to_string());
        let range = match want {
            CollectionKind::Calendar => Range {
                from: query.range.from,
                to: query.range.to,
            },
            CollectionKind::AddressBook => Range::default(),
        };
        let mut rows = db(&self.core().store, move |s| {
            s.objects(&name, &collection, after.as_deref(), range, limit + 1)
        })
        .await?;
        let next = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().and_then(|r| ItemId::new(r.item.clone()).ok())
        } else {
            None
        };
        Ok((rows, next))
    }

    pub(crate) async fn pim_events(
        &self,
        query: ObjectQuery,
    ) -> Result<ObjectPage<CalendarEvent>, NodeError> {
        let (rows, next) = self.objects(&query, CollectionKind::Calendar).await?;
        Ok(ObjectPage {
            items: rows
                .into_iter()
                .filter(|o| o.object.fields.kind != "contact")
                .filter_map(|o| event(&query.account, &query.collection, o))
                .collect(),
            next,
        })
    }

    pub(crate) async fn pim_contacts(
        &self,
        query: ObjectQuery,
    ) -> Result<ObjectPage<ContactCard>, NodeError> {
        let (rows, next) = self.objects(&query, CollectionKind::AddressBook).await?;
        Ok(ObjectPage {
            items: rows
                .into_iter()
                .filter_map(|o| card(&query.account, &query.collection, o))
                .collect(),
            next,
        })
    }

    async fn placed(&self, object: &ObjectRef) -> Result<ObjectInCollection, NodeError> {
        let (name, collection, item) = (
            object.account.to_string(),
            object.collection.to_string(),
            object.item.to_string(),
        );
        db(&self.core().store, move |s| {
            s.object_at(&name, &collection, &item)
        })
        .await?
        .ok_or(NodeError::NotFound)
    }

    pub(crate) async fn pim_raw(&self, object: &ObjectRef) -> Result<RawObject, NodeError> {
        self.unlocked()?;
        self.meta_for(&object.account, None).await?;
        let placed = self.placed(object).await?;
        let hash = BlobHash::parse(&placed.object.id).map_err(|_| NodeError::Internal)?;
        let core = self.core();
        match core.storage.blobs.get(&core.tenant, &hash).await {
            Ok(Some(bytes)) if hash.matches(&bytes) => Ok(RawObject {
                object: object.clone(),
                version: version(placed.version),
                content_type: placed.object.content_type,
                bytes,
            }),
            Ok(_) => Err(NodeError::Unavailable),
            Err(e) => Err(errors::storage(e)),
        }
    }

    /// Queues a whole object, already checked, through the owner.
    pub(crate) async fn queue_object(
        &self,
        write: &PutObject,
        object: Bytes,
    ) -> Result<CommandId, NodeError> {
        let core = self.core();
        let blob = core
            .storage
            .blobs
            .put(&core.tenant, object)
            .await
            .map_err(errors::storage)?;
        let body = CommandBody::PutObject {
            collection: write.collection.to_string(),
            item: write.item.as_ref().map(|i| ItemRef {
                id: i.to_string(),
                uid: None,
            }),
            blob,
            if_version: write.if_version.clone(),
            notify: write.notify,
        };
        let command = self.submit(&write.account, body).await?;
        self.wake(&write.account);
        Ok(command)
    }

    async fn writable(
        &self,
        account: &AccountId,
        collection: &CollectionId,
        class: CommandClass,
    ) -> Result<CollectionKind, NodeError> {
        self.unlocked()?;
        self.meta_for(account, Some(class)).await?;
        let (kind, read_only) = self.collection_kind(account, collection).await?;
        if read_only {
            return Err(NodeError::Forbidden);
        }
        Ok(kind)
    }

    pub(crate) async fn pim_put(
        &self,
        write: PutObject,
        object: Bytes,
    ) -> Result<CommandId, NodeError> {
        if let Some(v) = &write.if_version {
            api_pim::check_version(v)?;
        }
        let kind = self
            .writable(&write.account, &write.collection, CommandClass::PimWrite)
            .await?;
        api_pim::check_object(kind, &object)?;
        if let Some(item) = &write.item {
            self.placed(&ObjectRef {
                account: write.account.clone(),
                collection: write.collection.clone(),
                item: item.clone(),
            })
            .await?;
        }
        self.queue_object(&write, object).await
    }

    pub(crate) async fn pim_delete(
        &self,
        object: &ObjectRef,
        if_version: Option<String>,
        notify: bool,
    ) -> Result<CommandId, NodeError> {
        if let Some(v) = &if_version {
            api_pim::check_version(v)?;
        }
        self.writable(&object.account, &object.collection, CommandClass::PimWrite)
            .await?;
        self.placed(object).await?;
        let body = CommandBody::DeleteObject {
            collection: object.collection.to_string(),
            item: ItemRef {
                id: object.item.to_string(),
                uid: None,
            },
            if_version,
            notify,
        };
        let command = self.submit(&object.account, body).await?;
        self.wake(&object.account);
        Ok(command)
    }

    pub(crate) async fn pim_respond_event(
        &self,
        object: &ObjectRef,
        reply: InvitationAnswer,
        comment: Option<String>,
    ) -> Result<CommandId, NodeError> {
        if let Some(c) = &comment {
            api_pim::check_comment(c)?;
        }
        let kind = self
            .writable(
                &object.account,
                &object.collection,
                CommandClass::PimRespond,
            )
            .await?;
        if kind != CollectionKind::Calendar {
            return Err(NodeError::NotFound);
        }
        let placed = self.placed(object).await?;
        let body = CommandBody::RespondObject {
            collection: object.collection.to_string(),
            item: ItemRef {
                id: object.item.to_string(),
                uid: None,
            },
            answer: answer(reply),
            attendee: None,
            comment,
            if_version: placed.version,
            notify: true,
        };
        let command = self.submit(&object.account, body).await?;
        self.wake(&object.account);
        Ok(command)
    }

    pub(crate) async fn pim_respond_invitation(
        &self,
        account: &AccountId,
        message: &MessageId,
        reply: InvitationAnswer,
        comment: Option<String>,
    ) -> Result<CommandId, NodeError> {
        if let Some(c) = &comment {
            api_pim::check_comment(c)?;
        }
        self.unlocked()?;
        let meta = self
            .meta_for(account, Some(CommandClass::PimRespond))
            .await?;
        let raw = self.message_raw(account, message).await?;
        let core = self.core();
        let request = ContentParser::request(&raw);
        let rendered = core
            .content
            .render(request.clone())
            .await
            .map_err(|_| NodeError::Unavailable)?;
        if verify_rendered(&request, &rendered).is_err() {
            return Err(NodeError::Unavailable);
        }
        let Some(invitation) = rendered
            .facts
            .invitation
            .as_ref()
            .filter(|i| i.method == rinse_mail::facts::CalendarMethod::Request)
        else {
            return Err(NodeError::NotFound);
        };
        let organizer = invitation
            .organizer
            .as_ref()
            .map(|o| skein_itip::address(&o.address));
        let mut calendar = None;
        for part in rendered.attachments.iter().filter(|a| {
            matches!(
                a.declared_type.as_str(),
                "text/calendar" | "application/ics"
            ) || a
                .file_name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".ics"))
        }) {
            let Ok(decoded) = core
                .content
                .decode_part(PartRequest {
                    raw: raw.clone(),
                    part: part.part,
                    limits: ContentLimits::default(),
                })
                .await
            else {
                continue;
            };
            if decoded.bytes.len() > skein_itip::MAX_CALENDAR
                || !skein_itip::imip::is_calendar_object(&decoded.bytes)
            {
                continue;
            }
            let Ok(summary) = skein_itip::summary(&decoded.bytes) else {
                continue;
            };
            let same = summary.method == "REQUEST"
                && summary.component == "VEVENT"
                && invitation.uid.as_deref().is_none_or(|u| u == summary.uid)
                && summary.organizer.as_deref().map(skein_itip::address) == organizer;
            if same {
                calendar = Some(decoded.bytes);
                break;
            }
        }
        let calendar = calendar.ok_or(NodeError::NotFound)?;
        let own = skein_itip::address(meta.address.as_str());
        let invited = skein_itip::facts(&calendar)
            .is_ok_and(|f| f.attendees.iter().any(|a| a.address == own));
        if !invited {
            return Err(NodeError::NotFound);
        }
        let blob = core
            .storage
            .blobs
            .put(&core.tenant, calendar)
            .await
            .map_err(errors::storage)?;
        let sent = self
            .role_mailboxes(account, MailboxRole::Sent)
            .await?
            .into_iter()
            .next()
            .map(String::from);
        let body = CommandBody::RespondInvitation {
            invitation: blob,
            answer: answer(reply),
            attendee: Some(meta.address.to_string()),
            comment,
            save_to_sent: sent,
        };
        let command = self.submit(account, body).await?;
        self.wake(account);
        Ok(command)
    }

    async fn placed_objects(
        &self,
        account: &AccountId,
        kind: CollectionKind,
    ) -> Result<Vec<(String, ObjectInCollection)>, NodeError> {
        let mut out = Vec::new();
        for row in self.collection_rows(account).await? {
            if kind_of(&row) != Some(kind) {
                continue;
            }
            let mut after: Option<String> = None;
            while out.len() < proposals::MAX_OBJECTS {
                let (name, id, a) = (account.to_string(), row.id.clone(), after.clone());
                let page = db(&self.core().store, move |s| {
                    s.objects(&name, &id, a.as_deref(), Range::default(), 500)
                })
                .await?;
                let last = page.last().map(|o| o.item.clone());
                let n = page.len();
                out.extend(page.into_iter().map(|o| (row.id.clone(), o)));
                if n < 500 {
                    break;
                }
                after = last;
            }
        }
        Ok(out)
    }

    async fn calendar_objects(
        &self,
        account: &AccountId,
        kind: CollectionKind,
    ) -> Result<Vec<skein_view::ObjectFields>, NodeError> {
        Ok(self
            .placed_objects(account, kind)
            .await?
            .into_iter()
            .map(|(_, o)| o.object.fields)
            .collect())
    }

    pub(crate) async fn pim_proposals(
        &self,
        account: Option<&AccountId>,
    ) -> Result<Vec<EventProposal>, NodeError> {
        self.unlocked()?;
        let accounts = match account {
            Some(a) => {
                self.meta_for(a, None).await?;
                vec![a.clone()]
            }
            None => self
                .list_accounts()
                .await?
                .into_iter()
                .map(|a| a.id)
                .collect(),
        };
        let core = self.core();
        let mut out = Vec::new();
        for account in accounts {
            let uids: BTreeSet<String> = self
                .calendar_objects(&account, CollectionKind::Calendar)
                .await?
                .into_iter()
                .filter_map(|f| f.uid)
                .collect();
            let name = account.to_string();
            let filter = skein_view::Filter {
                tag: Some(proposals::EVENTS_TAG.to_owned()),
                ..skein_view::Filter::default()
            };
            let messages: Vec<MessageId> = db(&core.store, move |s| {
                s.messages_where(&name, &filter, None, proposals::MAX_LISTED)
            })
            .await?
            .into_iter()
            .filter_map(|e| MessageId::new(e.id).ok())
            .collect();
            out.extend(
                proposals::list(
                    &*core.local.control,
                    &core.tenant,
                    &account,
                    &messages,
                    &uids,
                )
                .await?,
            );
        }
        Ok(out)
    }

    async fn message_of(&self, account: &AccountId, message: &MessageId) -> Result<(), NodeError> {
        let (name, id) = (account.to_string(), message.to_string());
        if db(&self.core().store, move |s| s.has_message(&name, &id)).await? {
            Ok(())
        } else {
            Err(NodeError::NotFound)
        }
    }

    pub(crate) async fn pim_accept_proposal(
        &self,
        account: &AccountId,
        id: &ProposalId,
        calendar: &CollectionId,
    ) -> Result<CommandId, NodeError> {
        let kind = self
            .writable(account, calendar, CommandClass::PimWrite)
            .await?;
        if kind != CollectionKind::Calendar {
            return Err(NodeError::NotFound);
        }
        self.message_of(account, &id.message()).await?;
        let core = self.core();
        let control = &*core.local.control;
        let proposal = proposals::find(control, &core.tenant, account, id)
            .await?
            .ok_or(NodeError::NotFound)?;
        if proposal.change == bento_events::Change::Cancel {
            return Err(NodeError::NotFound);
        }
        let uid = proposals::uid_of(&proposal);
        let held = self
            .placed_objects(account, CollectionKind::Calendar)
            .await?
            .into_iter()
            .find(|(_, o)| o.object.fields.uid.as_deref() == Some(uid.as_str()));
        let now = core.clock.now_ms();
        let key = id.to_string();
        if let Some(done) = proposals::accepted(control, &core.tenant, account, &key).await?
            && done.holds(held.is_some(), now)
            && let Some(command) = done.id()
        {
            return Ok(command);
        }
        let write = match held {
            Some((collection, o)) => {
                let collection = CollectionId::new(collection).map_err(|_| NodeError::Internal)?;
                if self
                    .writable(account, &collection, CommandClass::PimWrite)
                    .await?
                    != CollectionKind::Calendar
                {
                    return Err(NodeError::NotFound);
                }
                PutObject {
                    account: account.clone(),
                    collection,
                    item: Some(ItemId::new(o.item).map_err(|_| NodeError::Internal)?),
                    if_version: version(o.version),
                    notify: false,
                }
            }
            None => PutObject {
                account: account.clone(),
                collection: calendar.clone(),
                item: None,
                if_version: None,
                notify: false,
            },
        };
        let object = proposals::checked(
            CollectionKind::Calendar,
            proposals::compose_event(&proposal, now),
        )?;
        let command = self.queue_object(&write, object).await?;
        core.accepts.watch(command.as_str());
        proposals::record_accept(control, &core.tenant, account, &key, &command, now).await?;
        Ok(command)
    }

    pub(crate) async fn pim_dismiss_proposal(
        &self,
        account: &AccountId,
        id: &ProposalId,
    ) -> Result<bool, NodeError> {
        self.unlocked()?;
        self.meta_for(account, None).await?;
        let core = self.core();
        proposals::dismiss(&*core.local.control, &core.tenant, account, id).await
    }

    async fn candidates_of(
        &self,
        account: &AccountId,
    ) -> Result<Vec<(ContactCandidate, bento_contacts::Candidate)>, NodeError> {
        let meta = self.meta_for(account, None).await?;
        let core = self.core();
        let sent: BTreeSet<String> = self
            .role_mailboxes(account, MailboxRole::Sent)
            .await?
            .into_iter()
            .map(String::from)
            .collect();
        let mut messages = Vec::new();
        let mut before: Option<(i64, String)> = None;
        while messages.len() < proposals::MAX_SCANNED {
            let (name, b) = (account.to_string(), before.clone());
            let page = db(&core.store, move |s| {
                s.messages_where(&name, &skein_view::Filter::default(), b, 500)
            })
            .await?;
            let n = page.len();
            before = page.last().map(|e| (e.sort_date, e.id.clone()));
            for e in page {
                let from = match e.from.as_slice() {
                    [one] => one.address.clone().map(|a| (a, one.name.clone())),
                    _ => None,
                };
                messages.push(proposals::Seen {
                    from,
                    recipients: e
                        .to
                        .iter()
                        .chain(e.cc.iter())
                        .filter_map(|a| a.address.clone())
                        .collect(),
                    sent: e.mailboxes.iter().any(|m| sent.contains(m)),
                    aligned: e.tags.iter().any(|t| t == proposals::ALIGNED_TAG),
                });
            }
            if n < 500 {
                break;
            }
        }
        let cards = self
            .calendar_objects(account, CollectionKind::AddressBook)
            .await?
            .into_iter()
            .map(|f| f.emails)
            .collect();
        let dismissed =
            proposals::dismissed_candidates(&*core.local.control, &core.tenant, account).await?;
        Ok(proposals::candidates(
            account,
            &meta.address.as_str().to_ascii_lowercase(),
            &proposals::Mail { messages, cards },
            &dismissed,
        ))
    }

    pub(crate) async fn pim_candidates(
        &self,
        account: &AccountId,
    ) -> Result<Vec<ContactCandidate>, NodeError> {
        self.unlocked()?;
        Ok(self
            .candidates_of(account)
            .await?
            .into_iter()
            .map(|(c, _)| c)
            .collect())
    }

    pub(crate) async fn pim_accept_candidate(
        &self,
        account: &AccountId,
        key: &str,
        address_book: &CollectionId,
    ) -> Result<CommandId, NodeError> {
        if !api_pim::is_candidate_key(key) {
            return Err(NodeError::InvalidInput);
        }
        let kind = self
            .writable(account, address_book, CommandClass::PimWrite)
            .await?;
        if kind != CollectionKind::AddressBook {
            return Err(NodeError::NotFound);
        }
        let core = self.core();
        let control = &*core.local.control;
        let candidate_key = format!("card-{key}");
        let listed = self
            .candidates_of(account)
            .await?
            .into_iter()
            .find(|(c, _)| c.key == key);
        let now = core.clock.now_ms();
        if let Some(done) =
            proposals::accepted(control, &core.tenant, account, &candidate_key).await?
            && done.holds(listed.is_none(), now)
            && let Some(command) = done.id()
        {
            return Ok(command);
        }
        let (candidate, _) = listed.ok_or(NodeError::NotFound)?;
        let object = proposals::checked(
            CollectionKind::AddressBook,
            proposals::compose_card(&candidate),
        )?;
        let command = self
            .queue_object(
                &PutObject {
                    account: account.clone(),
                    collection: address_book.clone(),
                    item: None,
                    if_version: None,
                    notify: false,
                },
                object,
            )
            .await?;
        core.accepts.watch(command.as_str());
        proposals::record_accept(
            control,
            &core.tenant,
            account,
            &candidate_key,
            &command,
            now,
        )
        .await?;
        Ok(command)
    }

    pub(crate) async fn pim_dismiss_candidate(
        &self,
        account: &AccountId,
        key: &str,
    ) -> Result<bool, NodeError> {
        if !api_pim::is_candidate_key(key) {
            return Err(NodeError::InvalidInput);
        }
        self.unlocked()?;
        let known = self
            .candidates_of(account)
            .await?
            .into_iter()
            .any(|(c, _)| c.key == key);
        if !known {
            return Ok(false);
        }
        let core = self.core();
        proposals::dismiss_candidate(&*core.local.control, &core.tenant, account, key).await?;
        Ok(true)
    }
}
