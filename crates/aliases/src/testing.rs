//! The conformance suite every implementation runs against a fresh service of its own (a fake
//! server or the memory service), through [`service`].

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::{
    AliasConnector, AliasError, AliasId, AliasMode, AliasService, CreateAlias, PageToken,
    ReplyMode, Secret, check,
};

/// A fresh service with no aliases, and how to sign in to it.
pub struct Fixture {
    /// The connector, pointed at the fresh service.
    pub connector: Arc<dyn AliasConnector>,
    /// A credential the service takes.
    pub good: Secret,
    /// A well-formed credential the service refuses.
    pub bad: Secret,
    /// The plan's alias limit, when the service enforces one of at most 50.
    pub limit: Option<u32>,
    /// A domain custom aliases may use, when the service creates custom aliases.
    pub custom_domain: Option<String>,
}

fn signed_in(f: &Fixture) -> Arc<dyn AliasService> {
    f.connector
        .connect(&f.good)
        .expect("a good credential connects")
}

async fn all(service: &dyn AliasService) -> Vec<crate::Alias> {
    let mut out = Vec::new();
    let mut after: Option<PageToken> = None;
    for _ in 0..1000 {
        let page = service.list(after.as_ref()).await.expect("lists");
        check::page(&page, after.as_ref()).expect("a page passes the checks");
        out.extend(page.aliases);
        match page.next {
            Some(n) => after = Some(n),
            None => {
                if let Some(total) = page.total {
                    assert_eq!(
                        total as usize,
                        out.len(),
                        "the last page's count differs from the listing"
                    );
                }
                return out;
            }
        }
    }
    panic!("listing never ended");
}

async fn create_one(f: &Fixture, service: &dyn AliasService, n: u32) -> crate::Alias {
    let caps = f.connector.info().capabilities;
    let request = if caps.create_random {
        CreateAlias {
            mode: AliasMode::Random,
            note: None,
        }
    } else {
        CreateAlias {
            mode: AliasMode::Custom {
                local_part: format!("conformance-{n}"),
                domain: f.custom_domain.clone().expect("a custom domain"),
            },
            note: None,
        }
    };
    let got = service.create(&request).await.expect("creates");
    check::created(&request, &got).expect("the created alias passes the checks");
    assert!(
        !check::is_reverse(&*f.connector, &got.address),
        "an alias has the form of a reverse address"
    );
    got
}

/// Runs every check against fresh fixtures from `factory`.
pub async fn service(factory: impl Fn() -> Fixture) {
    describes_itself(&factory());
    refuses_bad_credentials(&factory()).await;
    lifecycle(&factory()).await;
    custom_addresses(&factory()).await;
    unsupported_calls(&factory()).await;
    limits_hold(&factory()).await;
    reverse_addresses(&factory()).await;
    hostile_requests_never_leave(&factory()).await;
    paging(&factory()).await;
}

/// The connector's description passes [`check::info`].
pub fn describes_itself(f: &Fixture) {
    check::info(f.connector.info()).expect("the description passes the checks");
}

/// A refused credential is `AuthFailed` and changes nothing; malformed ones never connect.
pub async fn refuses_bad_credentials(f: &Fixture) {
    for bad in [Secret::from_text(""), Secret::new(vec![b'k'; 5000])] {
        assert!(
            matches!(f.connector.connect(&bad), Err(AliasError::InvalidInput)),
            "a malformed credential connected"
        );
    }
    let wrong = f
        .connector
        .connect(&f.bad)
        .expect("a well-formed credential connects");
    assert_eq!(wrong.limits().await, Err(AliasError::AuthFailed));
    let caps = f.connector.info().capabilities;
    if caps.list {
        assert_eq!(wrong.list(None).await.err(), Some(AliasError::AuthFailed));
    }
    if caps.create_random {
        let r = CreateAlias {
            mode: AliasMode::Random,
            note: None,
        };
        assert_eq!(wrong.create(&r).await.err(), Some(AliasError::AuthFailed));
    }
    if caps.list {
        assert!(
            all(&*signed_in(f)).await.is_empty(),
            "a refused call changed the service"
        );
    }
}

/// Create, list, disable, enable and delete round trip; unknown ids are `NotFound`.
pub async fn lifecycle(f: &Fixture) {
    let caps = f.connector.info().capabilities;
    if !caps.create_random && !caps.create_custom {
        return;
    }
    let s = signed_in(f);
    s.limits().await.expect("a good credential reads the plan");
    let a = create_one(f, &*s, 0).await;
    if caps.list {
        let listed = all(&*s).await;
        assert!(
            listed
                .iter()
                .any(|x| x.id == a.id && x.address == a.address)
        );
    }
    if caps.enable {
        let off = s.set_enabled(&a.id, false).await.expect("disables");
        check::toggled(&a.id, false, &off).expect("disabled as asked");
        let again = s
            .set_enabled(&a.id, false)
            .await
            .expect("disabling twice is fine");
        check::toggled(&a.id, false, &again).expect("still disabled");
        let on = s.set_enabled(&a.id, true).await.expect("enables");
        check::toggled(&a.id, true, &on).expect("enabled as asked");
    }
    let unknown = AliasId::new("no-such-alias-0").expect("a valid id");
    if caps.enable {
        assert_eq!(
            s.set_enabled(&unknown, true).await.err(),
            Some(AliasError::NotFound)
        );
    }
    if caps.delete {
        s.delete(&a.id).await.expect("deletes");
        assert_eq!(s.delete(&a.id).await, Err(AliasError::NotFound));
        assert_eq!(s.delete(&unknown).await, Err(AliasError::NotFound));
        if caps.list {
            assert!(!all(&*s).await.iter().any(|x| x.id == a.id));
        }
    }
}

/// A custom address is created exactly and is `Taken` the second time.
pub async fn custom_addresses(f: &Fixture) {
    if !f.connector.info().capabilities.create_custom {
        return;
    }
    let s = signed_in(f);
    let request = CreateAlias {
        mode: AliasMode::Custom {
            local_part: "garden-shop".into(),
            domain: f.custom_domain.clone().expect("a custom domain"),
        },
        note: None,
    };
    let got = s.create(&request).await.expect("creates a custom alias");
    check::created(&request, &got).expect("exactly the address asked for");
    assert!(!check::is_reverse(&*f.connector, &got.address));
    assert_eq!(s.create(&request).await.err(), Some(AliasError::Taken));
}

/// Calls the capabilities rule out are `Unsupported`.
pub async fn unsupported_calls(f: &Fixture) {
    let caps = f.connector.info().capabilities;
    let s = signed_in(f);
    let id = AliasId::new("whatever-1").expect("a valid id");
    if !caps.list {
        assert_eq!(s.list(None).await.err(), Some(AliasError::Unsupported));
    }
    if !caps.enable {
        assert_eq!(
            s.set_enabled(&id, false).await.err(),
            Some(AliasError::Unsupported)
        );
    }
    if !caps.delete {
        assert_eq!(s.delete(&id).await, Err(AliasError::Unsupported));
    }
    if !caps.create_random {
        let r = CreateAlias {
            mode: AliasMode::Random,
            note: None,
        };
        assert_eq!(s.create(&r).await.err(), Some(AliasError::Unsupported));
    }
    if caps.reply != ReplyMode::ReverseLookup {
        let who = crate::AliasAddress::new("friend@example.org").expect("valid");
        assert_eq!(
            s.reverse_address(&id, &who).await.err(),
            Some(AliasError::Unsupported)
        );
    }
}

/// Creating past the plan's limit is `LimitReached`.
pub async fn limits_hold(f: &Fixture) {
    let Some(limit) = f.limit else {
        return;
    };
    assert!(limit <= 50, "the fixture's limit is too large to reach");
    let s = signed_in(f);
    for i in 0..limit {
        create_one(f, &*s, i).await;
    }
    let r = CreateAlias {
        mode: AliasMode::Random,
        note: None,
    };
    if f.connector.info().capabilities.create_random {
        assert_eq!(s.create(&r).await.err(), Some(AliasError::LimitReached));
    }
    let plan = s.limits().await.expect("reads the plan");
    if let (Some(max), Some(used)) = (plan.max_aliases, plan.used) {
        assert!(used <= max);
    }
}

/// Reverse addresses stay at the service and are stable.
pub async fn reverse_addresses(f: &Fixture) {
    let info = f.connector.info();
    if info.capabilities.reply != ReplyMode::ReverseLookup {
        return;
    }
    let s = signed_in(f);
    let a = create_one(f, &*s, 0).await;
    let who = crate::AliasAddress::new("friend@example.org").expect("valid");
    let first = s
        .reverse_address(&a.id, &who)
        .await
        .expect("a reverse address");
    check::reverse(info, &who, &first).expect("the reverse address passes the checks");
    assert!(
        check::is_reverse(&*f.connector, &first),
        "a reverse address does not have the connector's reverse form"
    );
    for plain in info
        .reply_domains
        .iter()
        .chain(info.forwarding_domains.iter())
        .filter_map(|d| crate::AliasAddress::from_parts("bob", d).ok())
    {
        assert!(
            !check::is_reverse(&*f.connector, &plain),
            "an ordinary address at the service's domain counts as a reverse address"
        );
    }
    let second = s.reverse_address(&a.id, &who).await.expect("again");
    assert_eq!(first, second, "reverse addresses must be stable");
    let unknown = AliasId::new("no-such-alias-0").expect("a valid id");
    assert_eq!(
        s.reverse_address(&unknown, &who).await.err(),
        Some(AliasError::NotFound)
    );
}

/// Requests breaking [`check::create`] are refused and change nothing.
pub async fn hostile_requests_never_leave(f: &Fixture) {
    let caps = f.connector.info().capabilities;
    let s = signed_in(f);
    let domain = f
        .custom_domain
        .clone()
        .unwrap_or_else(|| "relay.example.net".into());
    for (local, dom) in [
        ("a@b", domain.as_str()),
        ("a\r\nbcc", domain.as_str()),
        ("", domain.as_str()),
        ("UPPER", domain.as_str()),
        ("ok", "not a domain"),
    ] {
        let r = CreateAlias {
            mode: AliasMode::Custom {
                local_part: local.into(),
                domain: dom.into(),
            },
            note: None,
        };
        let got = s.create(&r).await.err();
        if caps.create_custom {
            assert_eq!(
                got,
                Some(AliasError::InvalidInput),
                "a hostile address left"
            );
        } else {
            assert_eq!(got, Some(AliasError::Unsupported));
        }
    }
    if caps.notes && caps.create_random {
        let r = CreateAlias {
            mode: AliasMode::Random,
            note: Some("one\ntwo".into()),
        };
        assert_eq!(s.create(&r).await.err(), Some(AliasError::InvalidInput));
    }
    if caps.list {
        assert!(
            all(&*s).await.is_empty(),
            "a refused request changed the service"
        );
    }
}

/// Listing many aliases page by page gives each once.
pub async fn paging(f: &Fixture) {
    let caps = f.connector.info().capabilities;
    if !caps.list || !(caps.create_random || caps.create_custom) {
        return;
    }
    let n = f.limit.map_or(30, |l| l.min(30));
    let s = signed_in(f);
    let mut made = BTreeSet::new();
    for i in 0..n {
        let r = if caps.create_random {
            CreateAlias {
                mode: AliasMode::Random,
                note: None,
            }
        } else {
            CreateAlias {
                mode: AliasMode::Custom {
                    local_part: format!("page-{i}"),
                    domain: f.custom_domain.clone().expect("a custom domain"),
                },
                note: None,
            }
        };
        made.insert(s.create(&r).await.expect("creates").id);
    }
    let listed: Vec<AliasId> = all(&*s).await.into_iter().map(|a| a.id).collect();
    let unique: BTreeSet<AliasId> = listed.iter().cloned().collect();
    assert_eq!(unique.len(), listed.len(), "an alias was listed twice");
    assert_eq!(unique, made, "listing missed or invented aliases");
}
