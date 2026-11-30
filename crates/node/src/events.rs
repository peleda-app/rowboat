use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use futures::StreamExt;
use rowboat_api::{
    AccountId, CommandId, CommandOutcome, EVENT_BUFFER, EventStream, MailboxId, NodeEvent,
    SendOutcome,
};
use skein_view::{FillReport, OutcomeKind, PageReport, Touched, ViewObserver};
use tokio::sync::{broadcast, mpsc};

use crate::overlay::Overlay;

/// Fans events out to subscribers; a slow subscriber loses events and gets `Lagged`, it never
/// holds up the sender.
#[derive(Clone)]
pub(crate) struct Hub {
    tx: broadcast::Sender<NodeEvent>,
}

impl Hub {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(EVENT_BUFFER);
        Self { tx }
    }

    pub(crate) fn send(&self, event: NodeEvent) {
        let _ = self.tx.send(event);
    }

    pub(crate) fn subscribe(&self) -> EventStream {
        let rx = self.tx.subscribe();
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(e) => Some((e, rx)),
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    Some((NodeEvent::Lagged { missed }, rx))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        }))
        .boxed()
    }
}

/// Send commands the node queued and has not seen settle. A send being queued here is
/// announced first: its settlement (event and chore) waits until `send` kept its draft and
/// reported it waiting, however fast the engine runs it.
#[derive(Default)]
pub(crate) struct Sends(Mutex<BTreeMap<String, Pending>>);

enum Pending {
    Announcing(Option<Box<(Chore, NodeEvent)>>),
    Waiting,
}

impl Sends {
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Pending>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn add(&self, command: &str) {
        self.map()
            .entry(command.to_owned())
            .or_insert(Pending::Waiting);
    }

    /// A send about to be queued by this node: its settlement is held until
    /// [`Sends::announced`].
    pub(crate) fn announce(&self, command: &str) {
        self.map()
            .insert(command.to_owned(), Pending::Announcing(None));
    }

    /// The send was kept and reported waiting: the settlement that arrived meanwhile, if any,
    /// to hand on now.
    pub(crate) fn announced(&self, command: &str) -> Option<(Chore, NodeEvent)> {
        let mut map = self.map();
        match map.get_mut(command) {
            Some(Pending::Announcing(held)) => match held.take() {
                Some(settled) => {
                    map.remove(command);
                    Some(*settled)
                }
                None => {
                    map.insert(command.to_owned(), Pending::Waiting);
                    None
                }
            },
            _ => None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map().len()
    }

    pub(crate) fn contains(&self, command: &str) -> bool {
        self.map().contains_key(command)
    }

    pub(crate) fn remove(&self, command: &str) -> bool {
        self.map().remove(command).is_some()
    }

    /// A send settled: its chore and event to hand on now, or `None` while it is still being
    /// announced (they are held for [`Sends::announced`]).
    pub(crate) fn settle(
        &self,
        command: &str,
        chore: Chore,
        event: NodeEvent,
    ) -> Option<(Chore, NodeEvent)> {
        let mut map = self.map();
        if let Some(Pending::Announcing(held)) = map.get_mut(command) {
            *held = Some(Box::new((chore, event)));
            return None;
        }
        map.remove(command);
        Some((chore, event))
    }
}

/// Housekeeping the observer hands to the node's tasks, since it may not block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Chore {
    /// A send settled for good: drop its draft (sent) or bring it back (failed).
    SendDone { command: String, sent: bool },
    /// An accept of a proposal or candidate settled: `done` when its write was applied or may
    /// have been.
    Accepted {
        account: AccountId,
        command: String,
        done: bool,
    },
    /// A command of an account settled for good, issued by another node or none: the owner
    /// settles a draft waiting behind it.
    Settled {
        account: AccountId,
        command: String,
        sent: bool,
    },
    /// Messages arrived after the account's first sync: ask the notification policy.
    Arrived {
        account: AccountId,
        checkpoint: u64,
        added: Vec<skein_view::Added>,
    },
    /// Messages whose originals came late were filled: decide the arrivals held for them.
    Filled { account: AccountId },
}

/// Turns committed pages into events and settles the overlay.
pub(crate) struct Observer {
    pub hub: Hub,
    pub overlay: Arc<Overlay>,
    pub sends: Arc<Sends>,
    pub accepts: Arc<crate::proposals::Accepts>,
    pub chores: mpsc::Sender<Chore>,
    /// Accounts whose first sync finished, as far as committed pages tell.
    pub synced: Arc<Mutex<BTreeSet<String>>>,
}

impl ViewObserver for Observer {
    fn messages_filled(&self, report: &FillReport) {
        let Ok(account) = AccountId::new(report.account.clone()) else {
            return;
        };
        let mailboxes = match &report.mailboxes {
            Touched::Many => Some(Vec::new()),
            Touched::Some(list) if list.is_empty() => None,
            Touched::Some(list) => Some(
                list.iter()
                    .filter_map(|m| MailboxId::new(m.clone()).ok())
                    .collect(),
            ),
        };
        if let Some(mailboxes) = mailboxes {
            self.hub.send(NodeEvent::MessagesChanged {
                account: account.clone(),
                mailboxes,
            });
        }
        let _ = self.chores.try_send(Chore::Filled { account });
    }

    fn page_applied(&self, report: &PageReport) {
        let Ok(account) = AccountId::new(report.account.clone()) else {
            return;
        };
        let was_synced = {
            let mut synced = self.synced.lock().unwrap_or_else(|e| e.into_inner());
            let was = synced.contains(account.as_str());
            if report.first_sync_completed {
                synced.insert(account.to_string());
            }
            was
        };
        if was_synced && !report.rebuilt && report.added.iter().any(|a| !a.seen) {
            let sent = self.chores.try_send(Chore::Arrived {
                account: account.clone(),
                checkpoint: report.checkpoint,
                added: report.added.iter().filter(|a| !a.seen).cloned().collect(),
            });
            if sent.is_err() {
                tracing::warn!(%account, "the node is behind on arrivals; a page was not notified");
            }
        }
        if report.messages_added > 0
            || report.head > report.checkpoint
            || report.first_sync_completed
        {
            self.hub.send(NodeEvent::SyncProgress {
                account: account.clone(),
                first_sync_completed: report.first_sync_completed,
                messages: report.messages_added as u64,
                behind: report.head.saturating_sub(report.checkpoint),
            });
        }
        if report.mailboxes_changed {
            self.hub.send(NodeEvent::MailboxesChanged {
                account: account.clone(),
            });
        }
        let touched = match &report.mailboxes {
            Touched::Many => Some(Vec::new()),
            Touched::Some(list) if list.is_empty() => None,
            Touched::Some(list) => Some(
                list.iter()
                    .filter_map(|m| MailboxId::new(m.clone()).ok())
                    .collect(),
            ),
        };
        if let Some(mailboxes) = touched {
            self.hub.send(NodeEvent::MessagesChanged {
                account: account.clone(),
                mailboxes,
            });
        }
        for o in &report.outcomes {
            let Ok(command) = CommandId::new(o.command.clone()) else {
                continue;
            };
            let applied = matches!(o.kind, OutcomeKind::Applied | OutcomeKind::Sent { .. });
            self.overlay
                .settled(account.as_str(), command.as_str(), applied);
            let reason = || o.reason.clone().unwrap_or_else(|| "other".into());
            if self.sends.contains(command.as_str()) {
                let outcome = match o.kind {
                    OutcomeKind::Applied => continue,
                    OutcomeKind::Sent { refused } => SendOutcome::Sent { refused },
                    OutcomeKind::Failed | OutcomeKind::Conflict => {
                        SendOutcome::Failed { reason: reason() }
                    }
                    OutcomeKind::Uncertain => SendOutcome::Uncertain,
                };
                let sent = !matches!(outcome, SendOutcome::Failed { .. });
                let chore = Chore::SendDone {
                    command: command.to_string(),
                    sent,
                };
                let event = NodeEvent::SendSettled {
                    account: account.clone(),
                    command: command.clone(),
                    outcome,
                };
                if let Some((chore, event)) = self.sends.settle(command.as_str(), chore, event) {
                    let _ = self.chores.try_send(chore);
                    self.hub.send(event);
                }
                continue;
            }
            if self.accepts.take(command.as_str()) {
                let _ = self.chores.try_send(Chore::Accepted {
                    account: account.clone(),
                    command: command.to_string(),
                    done: !matches!(o.kind, OutcomeKind::Failed | OutcomeKind::Conflict),
                });
            }
            if !matches!(o.kind, OutcomeKind::Applied) {
                let _ = self.chores.try_send(Chore::Settled {
                    account: account.clone(),
                    command: command.to_string(),
                    sent: !matches!(o.kind, OutcomeKind::Failed | OutcomeKind::Conflict),
                });
            }
            let outcome = match o.kind {
                OutcomeKind::Applied | OutcomeKind::Sent { .. } => CommandOutcome::Applied,
                OutcomeKind::Failed => CommandOutcome::Failed { reason: reason() },
                OutcomeKind::Conflict => CommandOutcome::Conflict,
                OutcomeKind::Uncertain => CommandOutcome::Uncertain,
            };
            self.hub.send(NodeEvent::CommandSettled {
                account: account.clone(),
                command,
                outcome,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_slow_subscriber_gets_lagged_and_never_blocks_the_sender() {
        let hub = Hub::new();
        let mut slow = hub.subscribe();
        for _ in 0..(EVENT_BUFFER * 4) {
            hub.send(NodeEvent::AccountsChanged);
        }
        match slow.next().await.unwrap() {
            NodeEvent::Lagged { missed } => assert!(missed >= (EVENT_BUFFER * 3) as u64),
            other => panic!("{other:?}"),
        }
        assert_eq!(slow.next().await.unwrap(), NodeEvent::AccountsChanged);
    }

    fn settled(command: &str, outcome: SendOutcome) -> (Chore, NodeEvent) {
        (
            Chore::SendDone {
                command: command.into(),
                sent: !matches!(outcome, SendOutcome::Failed { .. }),
            },
            NodeEvent::SendSettled {
                account: AccountId::new(format!("a{}", "b".repeat(26))).unwrap(),
                command: CommandId::new(command.to_owned()).unwrap(),
                outcome,
            },
        )
    }

    #[test]
    fn a_send_settled_while_announced_waits_for_its_announcement() {
        let sends = Sends::default();
        let id = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
        sends.announce(id);
        assert!(sends.contains(id));
        let (chore, event) = settled(id, SendOutcome::Uncertain);
        assert_eq!(sends.settle(id, chore.clone(), event.clone()), None);
        assert!(sends.contains(id), "held, not settled yet");
        assert_eq!(sends.announced(id), Some((chore, event)));
        assert!(!sends.contains(id));
        assert_eq!(sends.announced(id), None, "handed on once");
    }

    #[test]
    fn a_send_announced_first_settles_at_once() {
        let sends = Sends::default();
        let id = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
        sends.announce(id);
        assert_eq!(sends.announced(id), None);
        assert!(sends.contains(id));
        let failed = settled(
            id,
            SendOutcome::Failed {
                reason: "rejected".into(),
            },
        );
        assert_eq!(
            sends.settle(id, failed.0.clone(), failed.1.clone()),
            Some(failed)
        );
        assert!(!sends.contains(id));
    }

    #[test]
    fn known_and_abandoned_sends_never_hold_a_settlement() {
        let sends = Sends::default();
        let loaded = "01ARZ3NDEKTSV4RRFFQ69G5FAY";
        sends.add(loaded);
        let sent = settled(loaded, SendOutcome::Sent { refused: 0 });
        assert_eq!(
            sends.settle(loaded, sent.0.clone(), sent.1.clone()),
            Some(sent)
        );
        let abandoned = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
        sends.announce(abandoned);
        assert!(sends.remove(abandoned));
        let late = settled(abandoned, SendOutcome::Uncertain);
        assert_eq!(
            sends.settle(abandoned, late.0.clone(), late.1.clone()),
            Some(late)
        );
        assert_eq!(sends.announced(abandoned), None);
        sends.add(loaded);
        sends.announce(loaded);
        assert_eq!(sends.announced(loaded), None);
    }

    #[test]
    fn a_report_becomes_events_and_settles_the_overlay() {
        let hub = Hub::new();
        let mut rx = hub.tx.subscribe();
        let (tx, mut chores) = mpsc::channel(8);
        let sends = Arc::new(Sends::default());
        let send_id = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
        sends.add(send_id);
        let obs = Observer {
            hub: hub.clone(),
            overlay: Arc::new(Overlay::default()),
            sends: sends.clone(),
            accepts: Arc::default(),
            chores: tx,
            synced: Arc::default(),
        };
        let account = format!("a{}", "b".repeat(26));
        obs.page_applied(&PageReport {
            account: account.clone(),
            checkpoint: 5,
            head: 9,
            messages_added: 2,
            mailboxes: Touched::Some(vec!["INBOX".into(), "bad\u{1}".into()]),
            outcomes: vec![
                skein_view::CommandOutcome {
                    command: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                    kind: OutcomeKind::Failed,
                    reason: Some("no_trash".into()),
                },
                skein_view::CommandOutcome {
                    command: send_id.into(),
                    kind: OutcomeKind::Applied,
                    reason: None,
                },
                skein_view::CommandOutcome {
                    command: send_id.into(),
                    kind: OutcomeKind::Sent { refused: 1 },
                    reason: None,
                },
                skein_view::CommandOutcome {
                    command: "../evil".into(),
                    kind: OutcomeKind::Applied,
                    reason: None,
                },
            ],
            ..PageReport::default()
        });
        let mut got = Vec::new();
        while let Ok(e) = rx.try_recv() {
            got.push(e);
        }
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(matches!(
            got[0],
            NodeEvent::SyncProgress {
                behind: 4,
                messages: 2,
                ..
            }
        ));
        assert!(
            matches!(&got[1], NodeEvent::MessagesChanged { mailboxes, .. } if mailboxes.len() == 1)
        );
        assert!(
            matches!(&got[2], NodeEvent::CommandSettled { outcome: CommandOutcome::Failed { reason }, .. } if reason == "no_trash")
        );
        assert!(matches!(
            got[3],
            NodeEvent::SendSettled {
                outcome: SendOutcome::Sent { refused: 1 },
                ..
            }
        ));
        assert_eq!(
            chores.try_recv().unwrap(),
            Chore::Settled {
                account: AccountId::new(account.clone()).unwrap(),
                command: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
                sent: false
            },
            "the owner settles a draft behind another node's command"
        );
        assert_eq!(
            chores.try_recv().unwrap(),
            Chore::SendDone {
                command: send_id.into(),
                sent: true
            }
        );
        assert!(!sends.contains(send_id));
    }

    #[test]
    fn a_fill_changes_the_lists_of_its_mailboxes_and_decides_what_waited_for_it() {
        let hub = Hub::new();
        let mut rx = hub.tx.subscribe();
        let (tx, mut chores) = mpsc::channel(8);
        let obs = Observer {
            hub: hub.clone(),
            overlay: Arc::new(Overlay::default()),
            sends: Arc::new(Sends::default()),
            accepts: Arc::default(),
            chores: tx,
            synced: Arc::default(),
        };
        let account = AccountId::new(format!("a{}", "b".repeat(26))).unwrap();
        obs.messages_filled(&FillReport {
            account: account.to_string(),
            messages: vec!["01".repeat(32)],
            mailboxes: Touched::Some(vec!["INBOX".into(), "bad\u{1}".into()]),
        });
        let mut got = Vec::new();
        while let Ok(e) = rx.try_recv() {
            got.push(e);
        }
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(
            matches!(&got[0], NodeEvent::MessagesChanged { account: a, mailboxes }
                if *a == account && mailboxes.len() == 1 && mailboxes[0].as_str() == "INBOX"),
            "{got:?}"
        );
        assert_eq!(
            chores.try_recv().unwrap(),
            Chore::Filled {
                account: account.clone()
            }
        );
        assert!(chores.try_recv().is_err(), "a fill is never an arrival");

        obs.messages_filled(&FillReport {
            account: account.to_string(),
            messages: Vec::new(),
            mailboxes: Touched::Many,
        });
        assert!(matches!(
            rx.try_recv().unwrap(),
            NodeEvent::MessagesChanged { mailboxes, .. } if mailboxes.is_empty()
        ));
        obs.messages_filled(&FillReport {
            account: "../evil".into(),
            messages: Vec::new(),
            mailboxes: Touched::Many,
        });
        assert!(rx.try_recv().is_err(), "a forged account is dropped");
    }

    fn added(n: u8, seen: bool) -> skein_view::Added {
        skein_view::Added {
            mailbox: "INBOX".into(),
            message: format!("{n:02x}").repeat(32),
            seen,
        }
    }

    #[test]
    fn only_arrivals_after_the_first_sync_reach_the_notification_policy() {
        let (tx, mut chores) = mpsc::channel(8);
        let obs = Observer {
            hub: Hub::new(),
            overlay: Arc::new(Overlay::default()),
            sends: Arc::new(Sends::default()),
            accepts: Arc::default(),
            chores: tx,
            synced: Arc::default(),
        };
        let account = format!("a{}", "b".repeat(26));
        let report = |first: bool, rebuilt: bool, added: Vec<skein_view::Added>| PageReport {
            account: account.clone(),
            first_sync_completed: first,
            rebuilt,
            messages_added: added.len(),
            added,
            ..PageReport::default()
        };
        obs.page_applied(&report(false, false, vec![added(1, false)]));
        obs.page_applied(&report(true, false, vec![added(2, false)]));
        assert!(chores.try_recv().is_err(), "backfill never notifies");
        obs.page_applied(&report(false, true, vec![added(3, false)]));
        assert!(chores.try_recv().is_err(), "a rebuild never notifies");
        obs.page_applied(&report(false, false, vec![added(4, true), added(5, false)]));
        match chores.try_recv().unwrap() {
            Chore::Arrived { added, .. } => {
                assert_eq!(added.len(), 1);
                assert!(!added[0].seen);
            }
            other => panic!("{other:?}"),
        }
        obs.page_applied(&report(false, false, vec![added(6, true)]));
        assert!(chores.try_recv().is_err(), "read arrivals never notify");
    }
}
