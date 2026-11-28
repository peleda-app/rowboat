//! Alias services on one node (docs/ALIASES.md): connecting with a sealed credential, managing
//! aliases, recognizing the alias a message came through without trusting what a sender writes,
//! replies that can only leave through the service, hostile service answers, and removal.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use rowboat_aliases::{Alias, AliasError, Capabilities};
use rowboat_aliases_memory::{Hostile, MemoryAliases, RELAY_DOMAIN, default_info};
use rowboat_api::*;
use rowboat_node::testing::{ALIAS_KEY, TestNode, test_node};
use skein_core::Flags;
use skein_mail::testing::ServerControl;

use common::*;

fn memory() -> ServiceKind {
    ServiceKind::new("memory").unwrap()
}

fn custom(local: &str) -> CreateAlias {
    CreateAlias {
        mode: AliasMode::Custom {
            local_part: local.into(),
            domain: RELAY_DOMAIN.into(),
        },
        note: None,
    }
}

async fn connected(t: &TestNode) -> AccountId {
    let account = add(t, "ada").await;
    t.node
        .api()
        .connect_alias_service(&account, &memory(), Secret::from_text(ALIAS_KEY))
        .await
        .unwrap();
    account
}

fn forwarded(n: usize, to: &str, auth: &[&str]) -> Vec<u8> {
    let mut m = String::new();
    for a in auth {
        m.push_str(&format!("Authentication-Results: {a}\r\n"));
    }
    m.push_str(&format!(
        "From: Shop {n} <shop_at_example.org_{n}@reply.relay.example.net>\r\nTo: {to}\r\nSubject: Forward {n}\r\nMessage-ID: <f{n}@example.org>\r\nDate: Mon, 2 Nov 2026 10:{:02}:00 +0000\r\n\r\nYour order {n} shipped.\r\n",
        n % 60
    ));
    m.into_bytes()
}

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

#[tokio::test(start_paused = true)]
async fn connecting_checks_the_credential_first_and_keeps_the_aliases() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let services = api.alias_services().await.unwrap();
    assert_eq!(services.len(), 1);
    assert_eq!(services[0].kind, memory());
    t.fakes.aliases().insert(Alias {
        id: AliasId::new("web-1").unwrap(),
        address: AliasAddress::new("made-on-the-web@relay.example.net").unwrap(),
        enabled: true,
        note: Some("Garden club".into()),
        mailboxes: vec![AliasAddress::new("ada@example.com").unwrap()],
        created_at: Some(1),
    });
    let account = add(&t, "ada").await;
    let refused = api
        .connect_alias_service(&account, &memory(), Secret::from_text("wrong-key-1"))
        .await;
    assert_eq!(refused, Err(NodeError::AuthFailed));
    assert!(api.alias_connections(None).await.unwrap().is_empty());
    for bad in ["", "two words"] {
        assert_eq!(
            api.connect_alias_service(&account, &memory(), Secret::from_text(bad))
                .await,
            Err(NodeError::InvalidInput)
        );
    }
    let unknown = ServiceKind::new("nosuch").unwrap();
    assert_eq!(
        api.connect_alias_service(&account, &unknown, Secret::from_text(ALIAS_KEY))
            .await,
        Err(NodeError::NotFound)
    );
    let stranger = AccountId::new(format!("a{}", "q".repeat(26))).unwrap();
    assert_eq!(
        api.connect_alias_service(&stranger, &memory(), Secret::from_text(ALIAS_KEY))
            .await,
        Err(NodeError::NotFound)
    );

    let c = api
        .connect_alias_service(&account, &memory(), Secret::from_text(ALIAS_KEY))
        .await
        .unwrap();
    assert_eq!(c.aliases, 1);
    assert_eq!(c.health, AliasHealth::Ok);
    assert!(c.limits.is_some());
    let listed = api.list_aliases(&account, None).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].note.as_deref(), Some("Garden club"));
    assert_eq!(listed[0].reply, ReplyMode::ReverseLookup);
    assert_eq!(
        api.alias_connections(Some(&account)).await.unwrap(),
        vec![c]
    );
}

#[tokio::test(start_paused = true)]
async fn aliases_are_created_toggled_and_deleted_at_the_service() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    let random = api
        .create_alias(
            &account,
            &memory(),
            CreateAlias {
                mode: AliasMode::Random,
                note: Some("Newsletters".into()),
            },
        )
        .await
        .unwrap();
    assert!(random.enabled);
    let shop = api
        .create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    assert_eq!(shop.address.as_str(), "shop@relay.example.net");
    assert_eq!(
        api.create_alias(&account, &memory(), custom("shop")).await,
        Err(NodeError::AddressTaken)
    );
    for bad in [custom("Shop"), custom("a@b"), custom("a\r\nbcc")] {
        assert_eq!(
            api.create_alias(&account, &memory(), bad).await,
            Err(NodeError::InvalidInput)
        );
    }
    let mut elsewhere = custom("shop2");
    if let AliasMode::Custom { domain, .. } = &mut elsewhere.mode {
        *domain = "other.example.net".into();
    }
    assert_eq!(
        api.create_alias(&account, &memory(), elsewhere).await,
        Err(NodeError::InvalidInput)
    );
    let off = api
        .set_alias_enabled(&account, &memory(), &shop.id, false)
        .await
        .unwrap();
    assert!(!off.enabled);
    assert!(
        !t.fakes
            .aliases()
            .aliases()
            .iter()
            .find(|a| a.id == shop.id)
            .unwrap()
            .enabled
    );
    assert!(
        api.delete_alias(&account, &memory(), &shop.id)
            .await
            .unwrap()
    );
    assert!(
        !api.delete_alias(&account, &memory(), &shop.id)
            .await
            .unwrap()
    );
    let left = api.list_aliases(&account, Some(&memory())).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, random.id);

    t.fakes.aliases().set_limit(Some(1));
    assert_eq!(
        api.create_alias(&account, &memory(), custom("full")).await,
        Err(NodeError::QuotaFull)
    );
    t.fakes.aliases().set_limit(None);
    t.fakes.aliases().fail_next(AliasError::Throttled {
        retry_after_secs: Some(7),
    });
    assert_eq!(
        api.create_alias(&account, &memory(), custom("later")).await,
        Err(NodeError::Throttled {
            retry_after_secs: Some(7)
        })
    );
    let c = api.alias_connections(Some(&account)).await.unwrap();
    assert_eq!(c[0].health, AliasHealth::Throttled);
    t.fakes.aliases().set_credential("rotated-key-2");
    assert_eq!(
        api.refresh_aliases(&account, &memory()).await,
        Err(NodeError::AuthFailed)
    );
    let c = api.alias_connections(Some(&account)).await.unwrap();
    assert_eq!(c[0].health, AliasHealth::AuthFailed);
    api.connect_alias_service(&account, &memory(), Secret::from_text("rotated-key-2"))
        .await
        .unwrap();
    let c = api.refresh_aliases(&account, &memory()).await.unwrap();
    assert_eq!(c.health, AliasHealth::Ok);
    assert!(
        api.disconnect_alias_service(&account, &memory())
            .await
            .unwrap()
    );
    assert!(
        !api.disconnect_alias_service(&account, &memory())
            .await
            .unwrap()
    );
    assert!(api.list_aliases(&account, None).await.unwrap().is_empty());
    assert_eq!(
        api.create_alias(&account, &memory(), custom("gone")).await,
        Err(NodeError::NotFound)
    );
}

#[tokio::test(start_paused = true)]
async fn the_alias_is_recognized_and_verified_only_by_the_services_signature_at_the_receiver() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    api.create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    let server = t.fakes.server("ada");
    let cases: [(usize, &str, Vec<&str>); 6] = [
        (
            1,
            "Shop@Relay.Example.Net",
            vec!["mx.example.com; dkim=pass header.d=relay.example.net"],
        ),
        (
            2,
            "shop@relay.example.net",
            vec!["mx.attacker.example; dkim=pass header.d=relay.example.net"],
        ),
        (
            3,
            "shop@relay.example.net",
            vec![
                "mx.example.com; dkim=none",
                "mx.example.com; dkim=pass header.d=relay.example.net",
            ],
        ),
        (
            4,
            "shop@relay.example.net",
            vec!["mx.example.com; dkim=pass header.d=attacker.example"],
        ),
        (
            5,
            "stranger@relay.example.net",
            vec!["mx.example.com; dkim=pass header.d=relay.example.net"],
        ),
        (6, "ada@example.com", vec![]),
    ];
    for (n, to, auth) in &cases {
        server
            .add("INBOX", &forwarded(*n, to, auth), Flags::default())
            .await;
    }
    let mut got = Vec::new();
    for (n, _, _) in &cases {
        let id = message_with_subject(&*api, &account, &format!("Forward {n}")).await;
        got.push(api.get_message(&account, &id).await.unwrap().alias);
    }
    let shop = AliasAddress::new("shop@relay.example.net").unwrap();
    let m = got[0].as_ref().expect("recognized");
    assert_eq!(
        (&m.address, m.verified),
        (&shop, false),
        "a forward signed by the service verifies no alias without its signed recipient header"
    );
    for (i, what) in [
        (1, "an authserv-id outside the receivers"),
        (2, "a forged field below the receiver's"),
        (3, "another signer"),
    ] {
        let m = got[i].as_ref().expect("recognized by recipient");
        assert_eq!(m.address, shop);
        assert!(!m.verified, "{what} verified the alias");
    }
    assert_eq!(
        got[4], None,
        "an unknown address at the service became an alias"
    );
    assert_eq!(got[5], None);
}

#[tokio::test(start_paused = true)]
async fn replies_from_an_alias_can_only_leave_through_the_service() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    let shop = api
        .create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    let friend = EmailAddress::new("friend@example.org").unwrap();
    let reverse = api
        .alias_reply_address(&account, &memory(), &shop.id, &friend)
        .await
        .unwrap();
    assert!(reverse.as_str().ends_with("@reply.relay.example.net"));
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &shop.id, &reverse)
            .await
            .unwrap(),
        reverse,
        "a reverse address stays as it is"
    );
    let draft = |to: &EmailAddress| Draft {
        id: None,
        account: account.clone(),
        to: vec![Recipient {
            name: None,
            address: to.clone(),
        }],
        cc: vec![],
        bcc: vec![],
        subject: "About my order".into(),
        text: "Thanks".into(),
        reply: None,
        attachments: vec![],
        cursor: None,
        revision: 0,
    };
    assert_eq!(
        api.send_from_alias(draft(&friend), &memory(), &shop.id)
            .await,
        Err(NodeError::InvalidInput),
        "a direct recipient would see the person's own address"
    );
    let mut hidden = draft(&reverse);
    hidden.bcc = vec![Recipient {
        name: None,
        address: friend.clone(),
    }];
    assert_eq!(
        api.send_from_alias(hidden, &memory(), &shop.id).await,
        Err(NodeError::InvalidInput)
    );
    let unknown = AliasId::new("nope").unwrap();
    assert_eq!(
        api.send_from_alias(draft(&reverse), &memory(), &unknown)
            .await,
        Err(NodeError::NotFound)
    );
    api.send_from_alias(draft(&reverse), &memory(), &shop.id)
        .await
        .unwrap();
    until("the reply to leave", || async {
        !t.fakes.sender().deliveries().is_empty()
    })
    .await;
    let sent = t.fakes.sender().deliveries();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].recipients, vec![reverse.as_str().to_owned()]);

    api.set_alias_enabled(&account, &memory(), &shop.id, false)
        .await
        .unwrap();
    assert_eq!(
        api.send_from_alias(draft(&reverse), &memory(), &shop.id)
            .await,
        Err(NodeError::InvalidInput),
        "a disabled alias sends nothing"
    );
    api.set_alias_enabled(&account, &memory(), &shop.id, true)
        .await
        .unwrap();
    t.fakes.aliases().set_replies(false);
    api.refresh_aliases(&account, &memory()).await.unwrap();
    assert_eq!(
        api.send_from_alias(draft(&reverse), &memory(), &shop.id)
            .await,
        Err(NodeError::Unsupported)
    );
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &shop.id, &friend)
            .await,
        Err(NodeError::Unsupported)
    );
    t.fakes.aliases().set_replies(true);
    t.fakes.aliases().insert(Alias {
        id: AliasId::new("elsewhere").unwrap(),
        address: AliasAddress::new("elsewhere@relay.example.net").unwrap(),
        enabled: true,
        note: None,
        mailboxes: vec![AliasAddress::new("someone@example.net").unwrap()],
        created_at: None,
    });
    api.refresh_aliases(&account, &memory()).await.unwrap();
    assert_eq!(
        api.send_from_alias(
            draft(&reverse),
            &memory(),
            &AliasId::new("elsewhere").unwrap()
        )
        .await,
        Err(NodeError::InvalidInput),
        "an alias forwarding to another mailbox never sends from this account"
    );
    assert_eq!(t.fakes.sender().deliveries().len(), 1);

    let unseen = EmailAddress::new("shop_at_example.org_9@reply.relay.example.net").unwrap();
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &shop.id, &unseen)
            .await,
        Err(NodeError::InvalidInput),
        "a reverse address no forward named"
    );
    assert_eq!(
        api.send_from_alias(draft(&unseen), &memory(), &shop.id)
            .await,
        Err(NodeError::InvalidInput)
    );
    t.fakes
        .server("ada")
        .add(
            "INBOX",
            &forwarded(
                7,
                "shop@relay.example.net",
                &["mx.example.com; dkim=pass header.d=relay.example.net"],
            ),
            Flags::default(),
        )
        .await;
    message_with_subject(&*api, &account, "Forward 7").await;
    let named = EmailAddress::new("shop_at_example.org_7@reply.relay.example.net").unwrap();
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &shop.id, &named)
            .await
            .unwrap(),
        named,
        "the reverse address a forward through this alias named"
    );
    api.send_from_alias(draft(&named), &memory(), &shop.id)
        .await
        .unwrap();
    until("the second reply to leave", || async {
        t.fakes.sender().deliveries().len() == 2
    })
    .await;
    let elsewhere = AliasId::new("elsewhere").unwrap();
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &elsewhere, &named)
            .await,
        Err(NodeError::InvalidInput),
        "a forward through another alias accounts for nothing here"
    );
}

fn draft_to(account: &AccountId, to: &[&EmailAddress]) -> Draft {
    Draft {
        id: None,
        account: account.clone(),
        to: to
            .iter()
            .map(|a| Recipient {
                name: None,
                address: (*a).clone(),
            })
            .collect(),
        cc: vec![],
        bcc: vec![],
        subject: "About my order".into(),
        text: "Thanks".into(),
        reply: None,
        attachments: vec![],
        cursor: None,
        revision: 0,
    }
}

#[tokio::test(start_paused = true)]
async fn a_reply_to_another_persons_alias_at_the_service_domain_never_leaves_with_the_real_address()
{
    let mut info = default_info();
    info.reply_domains = info.forwarding_domains.clone();
    let shared = MemoryAliases::with_info(info, ALIAS_KEY);
    let t = rowboat_node::testing::test_node_with_aliases(vec![Arc::new(shared.clone())])
        .await
        .unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    let shop = api
        .create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    let bob = EmailAddress::new("bob@relay.example.net").unwrap();
    assert_eq!(
        api.send_from_alias(draft_to(&account, &[&bob]), &memory(), &shop.id)
            .await,
        Err(NodeError::InvalidInput),
        "another person's alias at the service's domain is a direct recipient"
    );
    let forged = EmailAddress::new("bob_at_example.org_1@relay.example.net").unwrap();
    assert_eq!(
        api.send_from_alias(draft_to(&account, &[&forged]), &memory(), &shop.id)
            .await,
        Err(NodeError::InvalidInput),
        "a reverse-looking address the node never saw from the service"
    );
    let own = EmailAddress::new(shop.address.as_str()).unwrap();
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &shop.id, &own)
            .await,
        Err(NodeError::InvalidInput)
    );
    assert_eq!(
        api.send_from_alias(draft_to(&account, &[&own]), &memory(), &shop.id)
            .await,
        Err(NodeError::InvalidInput)
    );
    let through = api
        .alias_reply_address(&account, &memory(), &shop.id, &bob)
        .await
        .unwrap();
    assert_ne!(
        through, bob,
        "the service's reverse address, never the alias itself"
    );
    assert_eq!(
        api.alias_reply_address(&account, &memory(), &shop.id, &through)
            .await
            .unwrap(),
        through
    );
    assert!(t.fakes.sender().deliveries().is_empty());
    api.send_from_alias(draft_to(&account, &[&through]), &memory(), &shop.id)
        .await
        .unwrap();
    until("the reply to leave", || async {
        !t.fakes.sender().deliveries().is_empty()
    })
    .await;
    assert_eq!(
        t.fakes.sender().deliveries()[0].recipients,
        vec![through.as_str().to_owned()]
    );
}

#[tokio::test(start_paused = true)]
async fn a_refresh_never_overwrites_a_concurrent_toggle_with_a_stale_list() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    let shop = api
        .create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    let hold = t.fakes.aliases().hold_lists();
    let refresh = tokio::spawn({
        let api = t.node.api();
        let account = account.clone();
        async move { api.refresh_aliases(&account, &memory()).await }
    });
    hold.entered().await;
    let toggle = tokio::spawn({
        let api = t.node.api();
        let account = account.clone();
        let id = shop.id.clone();
        async move { api.set_alias_enabled(&account, &memory(), &id, false).await }
    });
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    hold.release();
    refresh.await.unwrap().unwrap();
    toggle.await.unwrap().unwrap();
    let kept = api.list_aliases(&account, None).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert!(
        !kept[0].enabled,
        "a stale listing turned a disabled alias back on"
    );
    assert_eq!(
        api.send_from_alias(
            draft_to(
                &account,
                &[&EmailAddress::new("r1.x@reply.relay.example.net").unwrap()]
            ),
            &memory(),
            &shop.id
        )
        .await,
        Err(NodeError::InvalidInput)
    );
}

#[tokio::test(start_paused = true)]
async fn hostile_service_answers_change_nothing() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    let shop = api
        .create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    let friend = EmailAddress::new("friend@example.org").unwrap();
    let fake = t.fakes.aliases();
    for hostile in [Hostile::ReverseToRecipient, Hostile::ReverseElsewhere] {
        fake.set_hostile(Some(hostile));
        assert_eq!(
            api.alias_reply_address(&account, &memory(), &shop.id, &friend)
                .await,
            Err(NodeError::ServerRefused)
        );
    }
    fake.set_hostile(None);
    api.create_alias(&account, &memory(), custom("second"))
        .await
        .unwrap();
    let before = api.list_aliases(&account, None).await.unwrap();
    for hostile in [
        Hostile::DuplicatePage,
        Hostile::BadNote,
        Hostile::LoopingPages,
    ] {
        fake.set_page_size(1);
        fake.set_hostile(Some(hostile));
        assert_eq!(
            api.refresh_aliases(&account, &memory()).await,
            Err(NodeError::ServerRefused)
        );
        assert_eq!(api.list_aliases(&account, None).await.unwrap(), before);
    }
    fake.set_hostile(Some(Hostile::WrongCreated));
    assert_eq!(
        api.create_alias(&account, &memory(), custom("third")).await,
        Err(NodeError::ServerRefused)
    );
    assert_eq!(api.list_aliases(&account, None).await.unwrap(), before);
    let c = api.alias_connections(Some(&account)).await.unwrap();
    assert_eq!(c[0].health, AliasHealth::Unreachable);
}

#[tokio::test(start_paused = true)]
async fn a_service_that_cannot_list_keeps_what_the_node_made() {
    let mut info = default_info();
    info.kind = ServiceKind::new("forwardonly").unwrap();
    info.capabilities = Capabilities {
        list: false,
        create_random: true,
        create_custom: false,
        enable: false,
        delete: false,
        notes: false,
        reply: rowboat_aliases::ReplyMode::ReverseAddress,
    };
    info.custom_domains.clear();
    let limited = MemoryAliases::with_info(info, "k-1");
    let t = rowboat_node::testing::test_node_with_aliases(vec![Arc::new(limited.clone())])
        .await
        .unwrap();
    let api = t.node.api();
    let account = add(&t, "ada").await;
    let kind = ServiceKind::new("forwardonly").unwrap();
    api.connect_alias_service(&account, &kind, Secret::from_text("k-1"))
        .await
        .unwrap();
    let a = api
        .create_alias(
            &account,
            &kind,
            CreateAlias {
                mode: AliasMode::Random,
                note: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(a.reply, ReplyMode::ReverseAddress);
    api.refresh_aliases(&account, &kind).await.unwrap();
    assert_eq!(
        api.list_aliases(&account, None).await.unwrap(),
        vec![a.clone()]
    );
    assert_eq!(
        api.set_alias_enabled(&account, &kind, &a.id, false).await,
        Err(NodeError::Unsupported)
    );
    assert_eq!(
        api.delete_alias(&account, &kind, &a.id).await,
        Err(NodeError::Unsupported)
    );
    let friend = EmailAddress::new("friend@example.org").unwrap();
    assert_eq!(
        api.alias_reply_address(&account, &kind, &a.id, &friend)
            .await,
        Err(NodeError::Unsupported)
    );
    assert_eq!(
        api.create_alias(&account, &kind, custom("named")).await,
        Err(NodeError::Unsupported)
    );
}

#[tokio::test(start_paused = true)]
async fn removing_the_account_forgets_its_aliases_and_credential() {
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    let account = connected(&t).await;
    api.create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    api.remove_account(&account).await.unwrap();
    until("the account to go", || async {
        api.list_accounts().await.unwrap().is_empty() && t.node.removed_for_tests(&account).await
    })
    .await;
    assert!(api.alias_connections(None).await.unwrap().is_empty());
    assert!(
        !t.node.holds_alias_records_for_tests(&account).await,
        "alias records or credentials outlived the account"
    );
    assert_eq!(
        t.fakes.aliases().aliases().len(),
        1,
        "the alias stays at the service"
    );
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn the_alias_credential_never_leaks() {
    const CANARY: &str = "canary-alias-key-7c2d";
    let capture = Capture::default();
    let writer = capture.clone();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .try_init();
    let t = test_node(0).await.unwrap();
    let api = t.node.api();
    t.fakes.aliases().set_credential(CANARY);
    let account = add(&t, "ada").await;
    let refused = api
        .connect_alias_service(
            &account,
            &memory(),
            Secret::from_text("canary-alias-key-wrong"),
        )
        .await
        .unwrap_err();
    let c = api
        .connect_alias_service(&account, &memory(), Secret::from_text(CANARY))
        .await
        .unwrap();
    let shop = api
        .create_alias(&account, &memory(), custom("shop"))
        .await
        .unwrap();
    let shown = format!(
        "{c:?} {:?} {shop:?} {refused} {refused:?} {:?}",
        api.list_aliases(&account, None).await.unwrap(),
        api.alias_connections(None).await.unwrap()
    );
    t.node.shutdown().await;
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for (what, text) in [("logs", logs), ("answers", shown)] {
        assert!(
            !text.contains("canary-alias-key"),
            "{what} carry the credential"
        );
        assert!(
            !text.contains("shop@relay"),
            "{what} carry an alias address in debug output"
        );
    }
    assert!(
        !grep(&t.dir.path().join("node/objects"), CANARY.as_bytes()),
        "the objects directory holds the credential in the clear"
    );
}

fn grep(dir: &std::path::Path, needle: &[u8]) -> bool {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            let p = e.path();
            if p.is_dir() {
                grep(&p, needle)
            } else {
                std::fs::read(&p)
                    .map(|b| b.windows(needle.len()).any(|w| w == needle))
                    .unwrap_or(false)
            }
        })
}
