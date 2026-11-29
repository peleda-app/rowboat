//! The mutating calls as data: the payloads phase 2 carries to another node as signed Baton
//! commands, one class per call. Phase 1 calls everything in process; the decoder exists so the
//! payload format is fixed and fuzzed from the start.

use serde::{Deserialize, Serialize};

use crate::NodeError;
use crate::aliases::{AliasId, CreateAlias, ServiceKind};
use crate::check;
use crate::ids::{AccountId, CommandId, DraftId, MailboxId};
use crate::push::{NotifyRules, PushRegistrationRequest};
use crate::types::{AccountPatch, AccountSetup, Draft, Targets};

/// Most bytes of an encoded request.
pub const MAX_REQUEST: usize = 40 * 1024 * 1024;

/// The Baton command class reserved for each mutating call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandClass {
    /// `add_account`.
    AccountAdd,
    /// `update_password`.
    AccountPassword,
    /// `update_account`.
    AccountUpdate,
    /// `remove_account`.
    AccountRemove,
    /// `sync_now`.
    Sync,
    /// `set_read`, `set_flagged`.
    Flags,
    /// `move_to`, `archive`.
    Move,
    /// `delete` to the trash.
    Delete,
    /// `delete` for good.
    DeleteForever,
    /// The draft calls.
    Draft,
    /// `send`.
    Send,
    /// `cancel_send`.
    SendCancel,
    /// `set_notify_rules`.
    NotifyRules,
    /// `register_push`, `unregister_push`, `push_gateway_challenge`.
    PushRegister,
    /// `set_takeover_delay`.
    TakeoverDelay,
    /// `connect_alias_service`, `disconnect_alias_service`.
    AliasConnect,
    /// `refresh_aliases`.
    AliasRefresh,
    /// `create_alias`.
    AliasCreate,
    /// `set_alias_enabled`.
    AliasUpdate,
    /// `delete_alias`.
    AliasDelete,
    /// `set_calendars`.
    PimSetup,
    /// `put_object`, `delete_object`, `accept_event_proposal`, `accept_contact_candidate`.
    PimWrite,
    /// `respond_event`, `respond_invitation`.
    PimRespond,
    /// `set_remote_content`.
    RemoteContent,
}

impl CommandClass {
    /// The class name as Baton carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccountAdd => "mail-account-add",
            Self::AccountPassword => "mail-account-password",
            Self::AccountUpdate => "mail-account-update",
            Self::AccountRemove => "mail-account-remove",
            Self::Sync => "mail-sync",
            Self::Flags => "mail-flags",
            Self::Move => "mail-move",
            Self::Delete => "mail-delete",
            Self::DeleteForever => "mail-delete-forever",
            Self::Draft => "mail-draft",
            Self::Send => "mail-send",
            Self::SendCancel => "mail-send-cancel",
            Self::NotifyRules => "notify-rules",
            Self::PushRegister => "push-register",
            Self::TakeoverDelay => "group-takeover-delay",
            Self::AliasConnect => "alias-connect",
            Self::AliasRefresh => "alias-refresh",
            Self::AliasCreate => "alias-create",
            Self::AliasUpdate => "alias-update",
            Self::AliasDelete => "alias-delete",
            Self::PimSetup => "pim-setup",
            Self::PimWrite => "pim-write",
            Self::PimRespond => "pim-respond",
            Self::RemoteContent => "remote-content",
        }
    }
}

/// A mutating call. Secrets never travel in a request: a password reaches the node only
/// through `add_account` and `update_password` in process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Add an account (the password follows separately).
    AddAccount {
        /// The setup.
        setup: AccountSetup,
    },
    /// Change an account.
    UpdateAccount {
        /// The account.
        account: AccountId,
        /// The changes.
        patch: AccountPatch,
    },
    /// Remove an account.
    RemoveAccount {
        /// The account.
        account: AccountId,
    },
    /// Sync one account or every account now.
    SyncNow {
        /// The account, or every account.
        account: Option<AccountId>,
    },
    /// Mark read or unread.
    SetRead {
        /// The messages.
        targets: Targets,
        /// Read or unread.
        read: bool,
    },
    /// Flag or unflag.
    SetFlagged {
        /// The messages.
        targets: Targets,
        /// Flagged or not.
        flagged: bool,
    },
    /// Move.
    MoveTo {
        /// The messages, all of one account.
        targets: Targets,
        /// The target mailbox.
        mailbox: MailboxId,
    },
    /// Archive.
    Archive {
        /// The messages.
        targets: Targets,
    },
    /// Delete.
    Delete {
        /// The messages.
        targets: Targets,
        /// For good instead of to the trash.
        permanent: bool,
    },
    /// Save a draft.
    SaveDraft {
        /// The draft.
        draft: Draft,
    },
    /// Delete a draft.
    DeleteDraft {
        /// The draft.
        id: DraftId,
    },
    /// Send.
    Send {
        /// The draft.
        draft: Draft,
    },
    /// Cancel a send inside its undo window.
    CancelSend {
        /// The account.
        account: AccountId,
        /// The command.
        command: CommandId,
    },
    /// Replace the person's notification rules.
    SetNotifyRules {
        /// The rules.
        rules: NotifyRules,
    },
    /// Register this device for push.
    RegisterPush {
        /// The registration.
        registration: PushRegistrationRequest,
    },
    /// Withdraw this device's push registration.
    UnregisterPush,
    /// Confirm a push gateway challenge this device received.
    PushGatewayChallenge {
        /// The challenge payload, 1 to [`crate::push::MAX_GATEWAY_CHALLENGE`] bytes.
        payload: Vec<u8>,
    },
    /// Set the group's takeover delay.
    SetTakeoverDelay {
        /// The delay in milliseconds, [`crate::MIN_TAKEOVER_DELAY_MS`] to
        /// [`crate::MAX_TAKEOVER_DELAY_MS`].
        delay_ms: u64,
    },
    /// Connect an alias service to an account (the credential follows separately).
    ConnectAliasService {
        /// The account.
        account: AccountId,
        /// The service.
        service: ServiceKind,
    },
    /// Disconnect an alias service from an account.
    DisconnectAliasService {
        /// The account.
        account: AccountId,
        /// The service.
        service: ServiceKind,
    },
    /// Read an account's aliases from a service again.
    RefreshAliases {
        /// The account.
        account: AccountId,
        /// The service.
        service: ServiceKind,
    },
    /// Create an alias.
    CreateAlias {
        /// The account.
        account: AccountId,
        /// The service.
        service: ServiceKind,
        /// The request.
        request: CreateAlias,
    },
    /// Turn an alias on or off.
    SetAliasEnabled {
        /// The account.
        account: AccountId,
        /// The service.
        service: ServiceKind,
        /// The alias.
        alias: AliasId,
        /// On or off.
        enabled: bool,
    },
    /// Delete an alias.
    DeleteAlias {
        /// The account.
        account: AccountId,
        /// The service.
        service: ServiceKind,
        /// The alias.
        alias: AliasId,
    },
    /// Allow or stop remote content for a sender.
    SetRemoteContent {
        /// An address or a domain.
        sender: String,
        /// Allowed or not.
        allowed: bool,
    },
    /// Send from an alias.
    SendFromAlias {
        /// The draft.
        draft: Draft,
        /// The service.
        service: ServiceKind,
        /// The alias.
        alias: AliasId,
    },
    /// Set or clear where an account's calendars and contacts are (a password follows
    /// separately).
    SetCalendars {
        /// The account.
        account: AccountId,
        /// The setup, `None` to stop.
        setup: Option<crate::PimSetup>,
    },
    /// Create or replace an object.
    PutObject {
        /// The write.
        write: crate::PutObject,
        /// The iCalendar object or vCard.
        object: String,
    },
    /// Delete an object.
    DeleteObject {
        /// The object.
        object: crate::ObjectRef,
        /// The version it was decided against.
        if_version: Option<String>,
        /// Tell the attendees.
        notify: bool,
    },
    /// Answer an invitation held in a calendar.
    RespondEvent {
        /// The event.
        object: crate::ObjectRef,
        /// The answer.
        answer: crate::InvitationAnswer,
        /// A note for the organizer.
        comment: Option<String>,
    },
    /// Answer an invitation that came by mail.
    RespondInvitation {
        /// The account.
        account: AccountId,
        /// The message.
        message: crate::MessageId,
        /// The answer.
        answer: crate::InvitationAnswer,
        /// A note for the organizer.
        comment: Option<String>,
    },
    /// Add an event proposal to a calendar.
    AcceptEventProposal {
        /// The account.
        account: AccountId,
        /// The proposal.
        proposal: crate::ProposalId,
        /// The calendar.
        calendar: crate::CollectionId,
    },
    /// Keep a contact candidate as a card.
    AcceptContactCandidate {
        /// The account.
        account: AccountId,
        /// The candidate's key.
        key: String,
        /// The address book.
        address_book: crate::CollectionId,
    },
}

impl Request {
    /// The command class the request travels under.
    pub fn class(&self) -> CommandClass {
        match self {
            Self::AddAccount { .. } => CommandClass::AccountAdd,
            Self::UpdateAccount { .. } => CommandClass::AccountUpdate,
            Self::RemoveAccount { .. } => CommandClass::AccountRemove,
            Self::SyncNow { .. } => CommandClass::Sync,
            Self::SetRead { .. } | Self::SetFlagged { .. } => CommandClass::Flags,
            Self::MoveTo { .. } | Self::Archive { .. } => CommandClass::Move,
            Self::Delete {
                permanent: false, ..
            } => CommandClass::Delete,
            Self::Delete {
                permanent: true, ..
            } => CommandClass::DeleteForever,
            Self::SaveDraft { .. } | Self::DeleteDraft { .. } => CommandClass::Draft,
            Self::Send { .. } => CommandClass::Send,
            Self::CancelSend { .. } => CommandClass::SendCancel,
            Self::SetNotifyRules { .. } => CommandClass::NotifyRules,
            Self::RegisterPush { .. }
            | Self::UnregisterPush
            | Self::PushGatewayChallenge { .. } => CommandClass::PushRegister,
            Self::SetTakeoverDelay { .. } => CommandClass::TakeoverDelay,
            Self::ConnectAliasService { .. } | Self::DisconnectAliasService { .. } => {
                CommandClass::AliasConnect
            }
            Self::RefreshAliases { .. } => CommandClass::AliasRefresh,
            Self::CreateAlias { .. } => CommandClass::AliasCreate,
            Self::SetAliasEnabled { .. } => CommandClass::AliasUpdate,
            Self::DeleteAlias { .. } => CommandClass::AliasDelete,
            Self::SendFromAlias { .. } => CommandClass::Send,
            Self::SetCalendars { .. } => CommandClass::PimSetup,
            Self::PutObject { .. }
            | Self::DeleteObject { .. }
            | Self::AcceptEventProposal { .. }
            | Self::AcceptContactCandidate { .. } => CommandClass::PimWrite,
            Self::RespondEvent { .. } | Self::RespondInvitation { .. } => CommandClass::PimRespond,
            Self::SetRemoteContent { .. } => CommandClass::RemoteContent,
        }
    }

    /// Runs the checks of [`crate::check`] that apply.
    pub fn check(&self) -> Result<(), NodeError> {
        match self {
            Self::AddAccount { setup } => check::setup(setup),
            Self::UpdateAccount { patch, .. } => check::patch(patch),
            Self::RemoveAccount { .. } | Self::SyncNow { .. } | Self::DeleteDraft { .. } => Ok(()),
            Self::CancelSend { .. } => Ok(()),
            Self::SetRead { targets, .. }
            | Self::SetFlagged { targets, .. }
            | Self::Archive { targets }
            | Self::Delete { targets, .. } => check::targets(targets),
            Self::MoveTo { targets, .. } => check::targets_of_one_account(targets),
            Self::SaveDraft { draft } => check::draft(draft),
            Self::Send { draft } => check::sendable(draft),
            Self::SetNotifyRules { rules } => rules.check().map_err(|_| NodeError::InvalidInput),
            Self::RegisterPush { registration } => registration.check(),
            Self::UnregisterPush => Ok(()),
            Self::PushGatewayChallenge { payload } => {
                if payload.is_empty() || payload.len() > crate::push::MAX_GATEWAY_CHALLENGE {
                    Err(NodeError::InvalidInput)
                } else {
                    Ok(())
                }
            }
            Self::ConnectAliasService { .. }
            | Self::DisconnectAliasService { .. }
            | Self::RefreshAliases { .. }
            | Self::SetAliasEnabled { .. }
            | Self::DeleteAlias { .. } => Ok(()),
            Self::CreateAlias { request, .. } => check::alias_request(request),
            Self::SendFromAlias { draft, .. } => check::sendable(draft),
            Self::SetCalendars { setup, .. } => {
                setup.as_ref().map_or(Ok(()), crate::pim::check_setup)
            }
            Self::PutObject { write, object } => {
                if let Some(v) = &write.if_version {
                    crate::pim::check_version(v)?;
                }
                if object.is_empty() || object.len() > crate::pim::MAX_OBJECT_BYTES {
                    return Err(NodeError::InvalidInput);
                }
                Ok(())
            }
            Self::DeleteObject { if_version, .. } => if_version
                .as_deref()
                .map_or(Ok(()), crate::pim::check_version),
            Self::RespondEvent { comment, .. } | Self::RespondInvitation { comment, .. } => {
                comment.as_deref().map_or(Ok(()), crate::pim::check_comment)
            }
            Self::AcceptEventProposal { .. } => Ok(()),
            Self::AcceptContactCandidate { key, .. } => {
                if crate::pim::is_candidate_key(key) {
                    Ok(())
                } else {
                    Err(NodeError::InvalidInput)
                }
            }
            Self::SetRemoteContent { sender, .. } => crate::original::remote_sender(sender),
            Self::SetTakeoverDelay { delay_ms } => {
                if (crate::MIN_TAKEOVER_DELAY_MS..=crate::MAX_TAKEOVER_DELAY_MS).contains(delay_ms)
                {
                    Ok(())
                } else {
                    Err(NodeError::InvalidInput)
                }
            }
        }
    }
}

/// The JSON form of `request`.
pub fn encode_request(request: &Request) -> Vec<u8> {
    serde_json::to_vec(request).unwrap_or_default()
}

/// Reads a request from untrusted bytes: at most [`MAX_REQUEST`] bytes of JSON, every id and
/// field checked on the way in and the request's checks run. Never panics.
pub fn decode_request(bytes: &[u8]) -> Result<Request, NodeError> {
    if bytes.len() > MAX_REQUEST {
        return Err(NodeError::InvalidInput);
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| NodeError::InvalidInput)?;
    request.check()?;
    Ok(request)
}
