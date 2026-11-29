use super::*;

fn long_world(extra: usize) -> World {
    let mut w = world();
    for i in 0..extra {
        w.log
            .append(
                &w.laptop.id,
                GroupOp::CreateResource {
                    resource: baton_core::ResourceId::new(format!("r{i}")).unwrap(),
                },
                Timestamp(T0 - DAY),
            )
            .unwrap();
    }
    w
}

#[test]
fn enroll_accepts_a_log_longer_than_one_request_batch() {
    let w = long_world(1500);
    assert!(w.log.entries().len() > wire::MAX_ENTRIES_PER_REQUEST);
    let e = env(&w);
    assert!(matches!(e.enroll(&w), Ok(Reply::Usage(_))));
    assert_eq!(e.usage(&w).head_seq, w.log.head_seq());
}

#[test]
fn a_log_at_its_caps_must_fit_in_one_request() {
    let mut c = BlindConfig::new(REALM);
    c.check().unwrap();
    assert!(
        c.max_log_bytes as usize + c.max_log_entries as usize * 4 + wire::OVERHEAD <= c.max_request,
        "the defaults let a full log enroll"
    );
    c.max_request = 2 * 1024 * 1024 + wire::OVERHEAD;
    c.max_log_bytes = 4 * 1024 * 1024;
    assert!(c.check().is_err());
}

#[test]
fn refused_requests_count_against_the_hourly_rate() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| {
        c.default_quota.requests_per_hour = 4
    });
    e.enroll(&w).unwrap();
    e.put(&w, Kind::Draft, 1, 1, b"d").unwrap();
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 1, b"d"),
        Err(BlindError::Conflict)
    );
    assert_eq!(
        e.put(&w, Kind::Draft, 1, 1, b"d"),
        Err(BlindError::Conflict)
    );
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, Body::Usage),
        Err(BlindError::RateLimited)
    );
}

#[test]
fn a_refused_request_cannot_be_replayed_once_it_would_succeed() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| c.max_slots_per_tenant = 1);
    e.enroll(&w).unwrap();
    let locator = match e
        .run(&w.laptop.id, w.tenant, Body::Open { ttl_ms: 0 })
        .unwrap()
    {
        Reply::Opened { locator, .. } => locator,
        r => panic!("unexpected {r:?}"),
    };
    let captured = e.req(
        &w.laptop.id,
        Scope::Tenant(w.tenant),
        &Body::Open { ttl_ms: 0 },
    );
    assert_eq!(e.svc.execute(&captured), Err(BlindError::Quota));
    e.run(&w.laptop.id, w.tenant, Body::Close { locator })
        .unwrap();
    assert_eq!(e.svc.execute(&captured), Err(BlindError::Replayed));
}

#[test]
fn a_tenant_at_the_highest_ticket_rate_is_not_busy_within_one_window() {
    let w = world();
    let e = env_for(&w, TicketPolicy::Open, |c| {
        c.default_quota.requests_per_hour = c.max_quota.requests_per_hour
    });
    e.enroll(&w).unwrap();
    for _ in 0..5000 {
        e.run(&w.laptop.id, w.tenant, Body::Usage).unwrap();
    }
}

#[test]
fn the_replay_share_must_cover_the_highest_rate() {
    let mut c = BlindConfig::new(REALM);
    c.replay_per_scope = 4096;
    assert!(c.check().is_err());
}

#[test]
fn a_queued_box_deletion_cannot_be_cancelled_by_reserving_again() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.run(&w.laptop.id, w.tenant, reserve(&reader(5), w.tenant))
        .unwrap();
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::ReleaseBox {
            box_id: box_of(&reader(5)),
        },
    )
    .unwrap();
    assert_eq!(
        e.run(&w.laptop.id, w.tenant, reserve(&reader(5), w.tenant)),
        Err(BlindError::Busy)
    );
    assert_eq!(e.svc.released_boxes(10).unwrap(), vec![box_of(&reader(5))]);
}

#[test]
fn revoking_the_instance_queues_its_boxes_at_once() {
    let mut w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    e.run(&w.laptop.id, w.tenant, reserve(&reader(6), w.tenant))
        .unwrap();
    let revoke = w
        .log
        .append(
            &w.laptop.id,
            GroupOp::RevokeNode {
                node: w.instance.public(),
            },
            Timestamp(T0),
        )
        .unwrap();
    assert_eq!(
        e.run(
            &w.phone.id,
            w.tenant,
            Body::AppendLog {
                entries: vec![revoke.encode()]
            }
        ),
        Err(BlindError::Gone)
    );
    assert_eq!(e.svc.released_boxes(10).unwrap(), vec![box_of(&reader(6))]);
}

fn second_tenant(e: &Env, w: &World) -> World {
    let other = second_tenant_unenrolled(w);
    e.run(
        &other.laptop.id,
        other.tenant,
        Body::Enroll {
            log: raw_log(&other.log),
            ticket: None,
        },
    )
    .unwrap();
    other
}

#[test]
fn another_tenant_cannot_cancel_a_queued_box_deletion() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let b = second_tenant(&e, &w);
    e.run(&w.laptop.id, w.tenant, reserve(&reader(7), w.tenant))
        .unwrap();
    e.run(
        &w.laptop.id,
        w.tenant,
        Body::ReleaseBox {
            box_id: box_of(&reader(7)),
        },
    )
    .unwrap();
    assert_eq!(
        e.run(&b.laptop.id, b.tenant, reserve(&reader(7), b.tenant)),
        Err(BlindError::Busy)
    );
    assert_eq!(e.svc.released_boxes(10).unwrap(), vec![box_of(&reader(7))]);
    e.svc.forget_released(&[box_of(&reader(7))]).unwrap();
    e.run(&b.laptop.id, b.tenant, reserve(&reader(7), b.tenant))
        .unwrap();
    assert!(e.svc.box_admits(&box_of(&reader(7)), &reader(7).public()));
}

#[test]
fn a_box_id_cannot_be_reserved_without_its_readers_consent() {
    let w = world();
    let e = env(&w);
    e.enroll(&w).unwrap();
    let b = second_tenant(&e, &w);
    let victim = reader(8);
    let id = box_of(&victim);
    let squatter = reader(9);
    let attempts = [
        Body::ReserveBox {
            box_id: id,
            reader: squatter.public(),
            proof: squatter.sign(
                wire::RESERVE_CONTEXT,
                &wire::reserve_message(REALM, &b.tenant, &id),
            ),
        },
        Body::ReserveBox {
            box_id: id,
            reader: victim.public(),
            proof: squatter.sign(
                wire::RESERVE_CONTEXT,
                &wire::reserve_message(REALM, &b.tenant, &id),
            ),
        },
        reserve(&victim, w.tenant),
        Body::ReserveBox {
            box_id: id,
            reader: victim.public(),
            proof: victim.sign(
                wire::RESERVE_CONTEXT,
                &wire::reserve_message("other.example.com", &b.tenant, &id),
            ),
        },
        Body::ReserveBox {
            box_id: id,
            reader: victim.public(),
            proof: victim.sign(CONTEXT, &wire::reserve_message(REALM, &b.tenant, &id)),
        },
    ];
    for body in attempts {
        assert_eq!(e.run(&b.laptop.id, b.tenant, body), Err(BlindError::Denied));
    }
    assert_eq!(e.usage(&w).boxes, 0);
    e.run(&w.laptop.id, w.tenant, reserve(&victim, w.tenant))
        .unwrap();
    assert!(e.svc.box_admits(&id, &victim.public()));
    assert!(
        !e.svc.box_admits(&id, &squatter.public()),
        "the gate compares the reader"
    );
}

#[test]
fn an_instance_with_an_allowlist_enrolls_only_listed_groups() {
    let w = world();
    let allow: std::collections::BTreeSet<[u8; 32]> = [w.tenant].into_iter().collect();
    let e = env_for(&w, TicketPolicy::Open, |c| c.enroll_allow = Some(allow));
    let s_world = second_tenant_unenrolled(&w);
    assert_eq!(
        e.run(
            &s_world.laptop.id,
            s_world.tenant,
            Body::Enroll {
                log: raw_log(&s_world.log),
                ticket: None,
            },
        ),
        Err(BlindError::Denied)
    );
    assert_eq!(e.svc.tenant_count().unwrap(), 0);
    e.enroll(&w).unwrap();
}

fn second_tenant_unenrolled(w: &World) -> World {
    let mut other = super::world();
    let proof = NodeCert::node_proof(
        &w.instance,
        &w.instance_kem,
        NodeClass::Blind,
        &other.owner.public(),
        LATER,
    );
    let cert = NodeCert::assemble(
        &other.owner,
        w.instance.public(),
        w.instance_kem.clone(),
        NodeClass::Blind,
        LATER,
        proof,
    )
    .unwrap();
    other
        .log
        .append(
            &other.laptop.id,
            GroupOp::CertifyNode { cert },
            Timestamp(T0 - DAY),
        )
        .unwrap();
    other
}
