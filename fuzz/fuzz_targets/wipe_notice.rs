#![no_main]

use std::sync::{Arc, OnceLock};

use baton_core::{GroupId, Timestamp};
use baton_group::NodeCert;
use baton_identity::Identity;
use baton_keys::{KemSecret, RecoveryRoot};
use baton_lease::NodeClass;
use libfuzzer_sys::fuzz_target;
use rowboat_group::wipe::{self, WipeMode};
use rowboat_group::{DAY_MS, Membership, NodeKeys, notice};

const T0: i64 = 1_800_000_000_000;

struct Fixture {
    runtime: tokio::runtime::Runtime,
    target: Membership,
    wipe: Vec<u8>,
}

fn keys(member: Option<&Identity>) -> NodeKeys {
    NodeKeys {
        identity: Identity::generate(),
        kem: KemSecret::generate(),
        member: member.cloned(),
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let now: rowboat_group::Now = Arc::new(|| Timestamp(T0));
        let (target, wipe) = runtime.block_on(async {
            let member = Identity::generate();
            let a = Membership::found(
                Arc::new(baton_state_memory::MemoryState::new()),
                GroupId::new("gfuzzgroup").unwrap(),
                keys(Some(&member)),
                RecoveryRoot::generate().public(),
                RecoveryRoot::generate().public(),
                NodeClass::Desktop,
                Timestamp(T0 + 400 * DAY_MS),
                now.clone(),
            )
            .await
            .unwrap();
            let k = keys(Some(&member));
            a.certify(NodeCert::new(
                &member,
                &k.identity,
                k.kem.public(),
                NodeClass::Desktop,
                Timestamp(T0 + 400 * DAY_MS),
            ))
            .await
            .unwrap();
            let target = Membership::adopt(
                Arc::new(baton_state_memory::MemoryState::new()),
                a.log(),
                k,
                Vec::new(),
                now,
            )
            .await
            .unwrap();
            wipe::prepare(&a, &target.node()).await.unwrap();
            a.revoke(&target.node()).await.unwrap();
            let command = wipe::issue(&a, &target.node(), WipeMode::KeysAndData).unwrap();
            (target, command.encode())
        });
        Fixture {
            runtime,
            target,
            wipe,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let mut frames = Vec::new();
    let mut rest = data.get(2..).unwrap_or_default();
    while rest.len() >= 2 && frames.len() < 64 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let end = (2 + len).min(rest.len());
        frames.push(rest[2..end].to_vec());
        rest = &rest[end..];
    }
    if let Some(&pick) = data.first() {
        let mut command = f.wipe.clone();
        if let Some(&at) = data.get(1) {
            let i = usize::from(at) * command.len() / 256;
            command[i] ^= pick | 1;
        }
        frames.extend(notice::notice_frames(&[], Some(&command)));
    }
    let got = f.runtime.block_on(notice::fuzz_receive(&f.target, &frames));
    assert!(
        !matches!(got, Ok(notice::Noticed::Wipe { .. })),
        "a tampered wipe without the genuine revocation never verifies"
    );
});
