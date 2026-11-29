use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use rowboat_push::{Attention, Notification, PushSecret};

use crate::*;

const AUD: &str = "alerts.example";
const NOW: i64 = 1_800_000_000_000;
const APNS: &str = "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn keys() -> BindingKeys {
    BindingKeys::new([42; 32], None)
}

fn target() -> Target {
    Target {
        platform: Platform::Apns,
        token: APNS.into(),
        topic: Some("app.example.peleda".into()),
    }
}

fn register(device: &SigningKey) -> Register {
    Register {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: device.verifying_key().to_bytes(),
        target: target(),
        at_ms: NOW,
    }
}

fn receipt_for(device: &SigningKey, t: &Target, keys: &BindingKeys, at: i64) -> Receipt {
    let r = Register {
        target: t.clone(),
        ..register(device)
    };
    let ch = issue_challenge(keys, &r, at);
    let confirm = Confirm {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: r.device,
        target: t.clone(),
        issued_ms: ch.issued_ms,
        code: ch.code,
    };
    verify_confirm(&confirm.sign(device), AUD, keys, at + 1000)
        .unwrap()
        .1
}

fn capability(device: &SigningKey, sender: &SigningKey) -> Capability {
    Capability {
        v: CAPABILITY_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: device.verifying_key().to_bytes(),
        sender: sender.verifying_key().to_bytes(),
        target: target(),
        receipt: receipt_for(device, &target(), &keys(), NOW - 10_000),
        not_before_ms: NOW - 1000,
        expires_ms: NOW + 86_400_000,
    }
}

fn sealed() -> Vec<u8> {
    let secret = PushSecret::generate();
    let n = Notification::new(
        "acct-1",
        &"ab".repeat(32),
        None,
        None,
        Attention::Alert,
        NOW,
    )
    .unwrap();
    rowboat_push::seal(&secret.public(), &[3; 32], &n).unwrap()
}

fn push(cap: Vec<u8>, content: Content) -> Push {
    Push {
        v: PUSH_VERSION,
        capability: cap,
        id: [1; 16],
        at_ms: NOW,
        content,
        priority: Priority::High,
        ttl_secs: 600,
        collapse_id: Some("thread-1".into()),
    }
}

fn good_push() -> Vec<u8> {
    let cap = capability(&key(1), &key(2)).sign(&key(1));
    push(cap, Content::Sealed(sealed())).sign(&key(2))
}

#[test]
fn the_whole_flow_accepts_a_sealed_push_and_a_wake() {
    let device = key(1);
    let r = verify_register(&register(&device).sign(&device), AUD, NOW).unwrap();
    assert_eq!(r.target, target());
    let ch = issue_challenge(&keys(), &r, NOW);
    let pushed = encode_challenge(&ch);
    assert_eq!(decode_challenge(&pushed).unwrap(), ch);

    let v = verify_push(&good_push(), AUD, &keys(), NOW).unwrap();
    assert!(!v.wake);
    assert!(sealed_shape_ok(&v.payload));
    assert_eq!(v.group, [7; 32]);
    assert_eq!(v.target, target());

    let cap = capability(&device, &key(2)).sign(&device);
    let wake = push(cap.clone(), Content::Wake).sign(&key(2));
    let v = verify_push(&wake, AUD, &keys(), NOW).unwrap();
    assert!(v.wake);
    assert_eq!(v.payload, WAKE_PAYLOAD);
    assert_eq!(v.capability_id, capability_id(&cap));
}

#[test]
fn real_sealed_payloads_of_both_buckets_have_the_shape() {
    let secret = PushSecret::generate();
    let long = "a".repeat(60);
    for sender in [None, Some(long.as_str())] {
        let n = Notification::new(
            "acct",
            &"cd".repeat(32),
            Some("person.direct"),
            sender,
            Attention::Alert,
            1,
        )
        .unwrap();
        let s = rowboat_push::seal(&secret.public(), &[1; 32], &n).unwrap();
        assert!(sealed_shape_ok(&s));
    }
}

#[test]
fn malformed_sealed_shapes_are_refused() {
    let s = sealed();
    let mut wrong_version = s.clone();
    wrong_version[0] = 9;
    let mut short = s.clone();
    short.pop();
    let mut long = s.clone();
    long.push(0);
    let mut enc_zero = s.clone();
    enc_zero[1] = 0;
    enc_zero[2] = 0;
    for bad in [
        wrong_version,
        short,
        long,
        enc_zero,
        vec![],
        vec![1],
        b"plain text".to_vec(),
    ] {
        assert!(!sealed_shape_ok(&bad));
        let cap = capability(&key(1), &key(2)).sign(&key(1));
        let p = push(cap, Content::Sealed(bad)).sign(&key(2));
        assert_eq!(
            verify_push(&p, AUD, &keys(), NOW),
            Err(WireError::BadPayload)
        );
    }
}

#[test]
fn an_oversized_payload_is_too_large() {
    let cap = capability(&key(1), &key(2)).sign(&key(1));
    let p = push(
        cap,
        Content::Sealed(vec![1; rowboat_push_send::MAX_PAYLOAD + 1]),
    )
    .sign(&key(2));
    assert_eq!(verify_push(&p, AUD, &keys(), NOW), Err(WireError::TooLarge));
    let huge = vec![0u8; MAX_PUSH + 1];
    assert_eq!(
        verify_push(&huge, AUD, &keys(), NOW),
        Err(WireError::TooLarge)
    );
}

#[test]
fn a_forged_capability_is_refused() {
    let mut cap = capability(&key(1), &key(2));
    cap.device = key(1).verifying_key().to_bytes();
    let forged = cap.sign(&key(9));
    let p = push(forged, Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadSignature)
    );
}

#[test]
fn a_stranger_with_its_own_key_has_no_receipt() {
    let stranger = key(5);
    let mut cap = capability(&stranger, &key(2));
    cap.receipt = receipt_for(&key(1), &target(), &keys(), NOW - 10_000);
    let p = push(cap.sign(&stranger), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadReceipt)
    );
}

#[test]
fn a_receipt_for_another_target_or_gateway_key_is_refused() {
    let mut cap = capability(&key(1), &key(2));
    let other = Target {
        platform: Platform::Fcm,
        token: "fcm-token-1".into(),
        topic: None,
    };
    cap.target = other;
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadReceipt)
    );

    let mut cap = capability(&key(1), &key(2));
    cap.receipt = receipt_for(&key(1), &target(), &BindingKeys::new([1; 32], None), NOW);
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadReceipt)
    );
}

#[test]
fn an_old_receipt_is_refused_and_a_rotated_key_still_accepts() {
    let mut cap = capability(&key(1), &key(2));
    cap.receipt = receipt_for(&key(1), &target(), &keys(), NOW - MAX_RECEIPT_AGE_MS - 2000);
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadReceipt)
    );

    let rotated = BindingKeys::new([43; 32], Some([42; 32]));
    assert!(verify_push(&good_push(), AUD, &rotated, NOW).is_ok());
    let dropped = BindingKeys::new([43; 32], None);
    assert_eq!(
        verify_push(&good_push(), AUD, &dropped, NOW),
        Err(WireError::BadReceipt)
    );
}

#[test]
fn a_capability_for_another_gateway_is_refused() {
    let mut cap = capability(&key(1), &key(2));
    cap.audience = "other.example".into();
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::WrongAudience)
    );
}

#[test]
fn windows_are_enforced() {
    let mut cap = capability(&key(1), &key(2));
    cap.expires_ms = NOW;
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(verify_push(&p, AUD, &keys(), NOW), Err(WireError::Expired));

    let mut cap = capability(&key(1), &key(2));
    cap.not_before_ms = NOW + SKEW_MS + 1;
    cap.expires_ms = NOW + SKEW_MS + 1000;
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::NotYetValid)
    );

    let mut cap = capability(&key(1), &key(2));
    cap.expires_ms = cap.not_before_ms + MAX_CAPABILITY_TTL_MS + 1;
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadWindow)
    );

    let mut cap = capability(&key(1), &key(2));
    cap.expires_ms = cap.not_before_ms;
    let p = push(cap.sign(&key(1)), Content::Wake).sign(&key(2));
    assert_eq!(
        verify_push(&p, AUD, &keys(), NOW),
        Err(WireError::BadWindow)
    );
}

#[test]
fn a_push_not_signed_by_the_sender_key_is_refused() {
    let cap = capability(&key(1), &key(2)).sign(&key(1));
    for signer in [key(1), key(3)] {
        let p = push(cap.clone(), Content::Wake).sign(&signer);
        assert_eq!(
            verify_push(&p, AUD, &keys(), NOW),
            Err(WireError::BadSignature)
        );
    }
}

#[test]
fn a_stale_push_is_refused() {
    let cap = capability(&key(1), &key(2)).sign(&key(1));
    for at in [NOW - SKEW_MS - 1, NOW + SKEW_MS + 1, i64::MIN, i64::MAX] {
        let mut p = push(cap.clone(), Content::Wake);
        p.at_ms = at;
        assert_eq!(
            verify_push(&p.sign(&key(2)), AUD, &keys(), NOW),
            Err(WireError::Stale)
        );
    }
}

#[test]
fn push_fields_keep_their_rules() {
    let cap = capability(&key(1), &key(2)).sign(&key(1));
    let mut p = push(cap.clone(), Content::Wake);
    p.collapse_id = Some("has space".into());
    assert_eq!(
        verify_push(&p.sign(&key(2)), AUD, &keys(), NOW),
        Err(WireError::BadPayload)
    );
    let mut p = push(cap.clone(), Content::Wake);
    p.ttl_secs = rowboat_push_send::MAX_TTL_SECS + 1;
    assert_eq!(
        verify_push(&p.sign(&key(2)), AUD, &keys(), NOW),
        Err(WireError::BadPayload)
    );
    let mut p = push(cap, Content::Wake);
    p.v = 2;
    assert_eq!(
        verify_push(&p.sign(&key(2)), AUD, &keys(), NOW),
        Err(WireError::UnknownVersion)
    );
}

#[test]
fn bytes_signed_as_one_kind_never_pass_as_another() {
    let device = key(1);
    let cap = capability(&device, &device).sign(&device);
    assert!(verify_register(&cap, AUD, NOW).is_err());
    let reg = register(&device).sign(&device);
    assert!(verify_capability(&reg, AUD, &keys(), NOW).is_err());
    assert!(verify_push(&reg, AUD, &keys(), NOW).is_err());
    let mut body_as_push = capability(&device, &device);
    body_as_push.v = 1;
    let as_push_ctx = crate::sign(&device, PUSH_CONTEXT, crate::encode(&body_as_push));
    assert!(verify_capability(&as_push_ctx, AUD, &keys(), NOW).is_err());
}

#[test]
fn registrations_are_checked() {
    let device = key(1);
    let mut r = register(&device);
    r.audience = "other.example".into();
    assert_eq!(
        verify_register(&r.sign(&device), AUD, NOW),
        Err(WireError::WrongAudience)
    );
    let mut r = register(&device);
    r.at_ms = NOW - SKEW_MS - 1;
    assert_eq!(
        verify_register(&r.sign(&device), AUD, NOW),
        Err(WireError::Stale)
    );
    let mut r = register(&device);
    r.at_ms = i64::MIN;
    assert_eq!(
        verify_register(&r.sign(&device), AUD, NOW),
        Err(WireError::Stale)
    );
    let mut r = register(&device);
    r.target.token = "NOT-HEX".into();
    assert_eq!(
        verify_register(&r.sign(&device), AUD, NOW),
        Err(WireError::BadTarget)
    );
    let r = register(&device);
    assert_eq!(
        verify_register(&r.sign(&key(2)), AUD, NOW),
        Err(WireError::BadSignature)
    );
    let mut r = register(&device);
    r.target = Target {
        platform: Platform::Wns,
        token: "https://db5p.notify.windows.com/?token=Aw".into(),
        topic: None,
    };
    assert!(verify_register(&r.sign(&device), AUD, NOW).is_ok());
    r.target.token = "ftp://x".into();
    assert_eq!(
        verify_register(&r.sign(&device), AUD, NOW),
        Err(WireError::BadTarget)
    );
}

#[test]
fn confirms_need_the_code_for_this_device_and_target_in_time() {
    let device = key(1);
    let r = register(&device);
    let ch = issue_challenge(&keys(), &r, NOW);
    let confirm = |code: [u8; 32], issued: i64, signer: &SigningKey, dev: [u8; 32], t: Target| {
        Confirm {
            v: REGISTER_VERSION,
            audience: AUD.into(),
            device: dev,
            target: t,
            issued_ms: issued,
            code,
        }
        .sign(signer)
    };
    let dev = r.device;
    assert!(
        verify_confirm(
            &confirm(ch.code, NOW, &device, dev, target()),
            AUD,
            &keys(),
            NOW + 1
        )
        .is_ok()
    );
    let mut wrong = ch.code;
    wrong[0] ^= 1;
    assert_eq!(
        verify_confirm(
            &confirm(wrong, NOW, &device, dev, target()),
            AUD,
            &keys(),
            NOW + 1
        )
        .err(),
        Some(WireError::BadChallenge)
    );
    assert_eq!(
        verify_confirm(
            &confirm(ch.code, NOW, &device, dev, target()),
            AUD,
            &keys(),
            NOW + CHALLENGE_LIFETIME_MS + 1
        )
        .err(),
        Some(WireError::BadChallenge)
    );
    let other = key(4);
    assert_eq!(
        verify_confirm(
            &confirm(
                ch.code,
                NOW,
                &other,
                other.verifying_key().to_bytes(),
                target()
            ),
            AUD,
            &keys(),
            NOW + 1
        )
        .err(),
        Some(WireError::BadChallenge),
        "a code seen by someone else is useless under another key"
    );
    let fcm = Target {
        platform: Platform::Fcm,
        token: "fcm-1".into(),
        topic: None,
    };
    assert_eq!(
        verify_confirm(
            &confirm(ch.code, NOW, &device, dev, fcm),
            AUD,
            &keys(),
            NOW + 1
        )
        .err(),
        Some(WireError::BadChallenge)
    );
    assert_eq!(
        verify_confirm(
            &confirm(ch.code, NOW + 1, &device, dev, target()),
            AUD,
            &keys(),
            NOW + 1
        )
        .err(),
        Some(WireError::BadChallenge)
    );
}

#[test]
fn receipts_and_challenges_decode_strictly() {
    let r = receipt_for(&key(1), &target(), &keys(), NOW);
    assert_eq!(decode_receipt(&r.encode()).unwrap(), r);
    let mut longer = r.encode();
    longer.push(0);
    assert!(decode_receipt(&longer).is_err());
    assert!(decode_challenge(&[2; CHALLENGE_LEN - 1]).is_err());
    assert!(decode_challenge(&[1; CHALLENGE_LEN]).is_err());
}

#[test]
fn debug_never_shows_tokens_payloads_or_keys() {
    let v = verify_push(&good_push(), AUD, &keys(), NOW).unwrap();
    let s = format!("{v:?} {:?}", keys());
    assert!(!s.contains(APNS));
    assert!(!s.contains("42, 42"));
    assert!(!s.contains(&format!("{:?}", &v.payload[3..19])));
    assert!(!s.contains(&format!("{:?}", v.capability_id)));
    assert!(s.contains("<hidden>"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_bit_flip_of_a_push_is_refused(i in 0usize..4000, bit in 0u8..8) {
        let mut p = good_push();
        let i = i % p.len();
        p[i] ^= 1 << bit;
        prop_assert!(verify_push(&p, AUD, &keys(), NOW).is_err());
    }

    #[test]
    fn any_truncation_of_a_push_is_refused(n in 0usize..4000) {
        let p = good_push();
        let n = n % p.len();
        prop_assert!(verify_push(&p[..n], AUD, &keys(), NOW).is_err());
    }

    #[test]
    fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = verify_push(&b, AUD, &keys(), NOW);
        let _ = verify_capability(&b, AUD, &keys(), NOW);
        let _ = verify_register(&b, AUD, NOW);
        let _ = verify_confirm(&b, AUD, &keys(), NOW);
        let _ = decode_receipt(&b);
        let _ = decode_challenge(&b);
        let _ = sealed_shape_ok(&b);
    }
}

#[test]
fn encodings_are_pinned_for_other_implementations() {
    let device = key(1);
    let reg = register(&device).sign(&device);
    let cap = capability(&device, &key(2)).sign(&device);
    let p = push(cap.clone(), Content::Wake).sign(&key(2));
    let digest = |b: &[u8]| blake3::hash(b).to_hex().to_string();
    assert_eq!(
        digest(&reg),
        "4c8c2e22788dfcc4c23f493e8d865b69bee6b9963855fc700f372c4cb1c61188"
    );
    assert_eq!(
        digest(&cap),
        "af3b56979041cedd75dfd9c5490942ea16e5177a42d2d071c64ec8c11766141c"
    );
    assert_eq!(
        digest(&p),
        "f4f628c315493755f5acf1145ff7c1d27460751468979403c4c1ce4f35dad523"
    );
    let rv = Revoke {
        v: REVOKE_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: device.verifying_key().to_bytes(),
        target: target(),
        receipt: receipt_for(&device, &target(), &keys(), NOW - 10_000),
        before_ms: NOW - 1000,
        at_ms: NOW,
    }
    .sign(&device);
    assert_eq!(
        digest(&rv),
        "702a2c8a1340622c4a339c6b257d5ba6ea643d7da2a79ebd8369fda980a89601"
    );
}

fn fixed_sealed() -> Vec<u8> {
    let mut b = vec![rowboat_push::PUSH_VERSION];
    b.extend_from_slice(&u16::try_from(XWING_ENC).unwrap().to_be_bytes());
    b.extend((0..XWING_ENC + rowboat_push::BUCKETS[0] + 16).map(|i| (i * 7 % 251) as u8));
    assert!(sealed_shape_ok(&b));
    b
}

#[test]
fn enrollment_and_sealed_pushes_are_pinned_for_other_implementations() {
    let device = key(1);
    let digest = |b: &[u8]| blake3::hash(b).to_hex().to_string();
    let ch = issue_challenge(&keys(), &register(&device), NOW - 10_000);
    assert_eq!(
        digest(&encode_challenge(&ch)),
        "2ce692b60dee68594d71d15ee29021ee13ecf8f384827fc25092ce05843e08f8"
    );
    let confirm = Confirm {
        v: REGISTER_VERSION,
        audience: AUD.into(),
        device: device.verifying_key().to_bytes(),
        target: target(),
        issued_ms: ch.issued_ms,
        code: ch.code,
    }
    .sign(&device);
    assert_eq!(
        digest(&confirm),
        "dda96d36f942678bf02081c1c4280b1eca968c89051c5dbf9a85a2ad56076a4c"
    );
    let receipt = verify_confirm(&confirm, AUD, &keys(), NOW - 9_000)
        .unwrap()
        .1;
    assert_eq!(
        receipt,
        receipt_for(&device, &target(), &keys(), NOW - 10_000)
    );
    assert_eq!(
        digest(&receipt.encode()),
        "f9fb429fa1b34198b5310b357e8765cbf147312d59a923f330ef38f8d0c4c2c7"
    );
    assert_eq!(decode_receipt(&receipt.encode()).unwrap(), receipt);
    let cap = capability(&device, &key(2)).sign(&device);
    let sealed = Push {
        priority: Priority::Normal,
        ..push(cap, Content::Sealed(fixed_sealed()))
    }
    .sign(&key(2));
    assert_eq!(
        digest(&sealed),
        "6000d19abf7ad08f40adefebb16b04dc721c9e54f591c2cf7a1c5a665aafc002"
    );
    assert!(verify_push(&sealed, AUD, &keys(), NOW).is_ok());
}

#[test]
fn rowboat_seals_with_the_x_wing_encapsulation_length() {
    let s = sealed();
    assert_eq!(usize::from(u16::from_be_bytes([s[1], s[2]])), XWING_ENC);
    assert_eq!(XWING_ENC, 1120);
    assert!(
        [3 + XWING_ENC + 256 + 16, 3 + XWING_ENC + 512 + 16].contains(&s.len()),
        "exactly two lengths"
    );
}

#[test]
fn sealed_shapes_with_another_encapsulation_length_are_refused() {
    for enc in [1usize, 32, 1119, 1121, 2048] {
        for bucket in rowboat_push::BUCKETS {
            let mut b = vec![rowboat_push::PUSH_VERSION];
            b.extend_from_slice(&u16::try_from(enc).unwrap().to_be_bytes());
            b.extend(std::iter::repeat_n(7u8, enc + bucket + 16));
            assert!(!sealed_shape_ok(&b), "enc {enc} bucket {bucket}");
        }
    }
    for bucket in rowboat_push::BUCKETS {
        let mut b = vec![rowboat_push::PUSH_VERSION];
        b.extend_from_slice(&u16::try_from(XWING_ENC).unwrap().to_be_bytes());
        b.extend(std::iter::repeat_n(7u8, XWING_ENC + bucket + 16));
        assert!(sealed_shape_ok(&b));
    }
}

fn up(token: &str) -> Target {
    Target {
        platform: Platform::UnifiedPush,
        token: token.into(),
        topic: None,
    }
}

#[test]
fn endpoint_spellings_of_one_endpoint_share_one_digest() {
    let base = up("https://ntfy.sh/topic?up=1");
    assert!(base.ok());
    for v in [
        "https://NTFY.sh/topic?up=1",
        "https://ntfy.sh:443/topic?up=1",
        "https://ntfy.sh/./topic?up=1",
        "https://ntfy.sh/top%69c?up=1",
        "https://ntfy.sh/topic?u%70=1",
    ] {
        assert!(up(v).ok(), "{v}");
        assert_eq!(up(v).digest(), base.digest(), "{v}");
    }
    assert_eq!(
        up("https://ntfy.sh/t?b=2&a=1").digest(),
        up("https://ntfy.sh/t?a=1&b=2").digest()
    );
    assert_ne!(up("https://ntfy.sh/Topic?up=1").digest(), base.digest());
    assert_ne!(
        up("https://ntfy.sh:8443/topic?up=1").digest(),
        base.digest()
    );
    assert_ne!(up("http://ntfy.sh/topic?up=1").digest(), base.digest());
    let wns = |t: &str| Target {
        platform: Platform::Wns,
        token: t.into(),
        topic: None,
    };
    assert_eq!(
        wns("https://DB5P.Notify.Windows.com:443/?token=AbC").digest(),
        wns("https://db5p.notify.windows.com/?token=AbC").digest()
    );
    assert_ne!(
        wns("https://db5p.notify.windows.com/?token=abc").digest(),
        wns("https://db5p.notify.windows.com/?token=AbC").digest()
    );
}

#[test]
fn endpoints_with_fragments_credentials_or_no_host_are_refused() {
    for bad in [
        "https://ntfy.sh/topic#frag",
        "https://user:pass@ntfy.sh/topic",
        "https://user@ntfy.sh/topic",
        "https://[::1/topic",
        "https:///topic",
    ] {
        assert!(!up(bad).ok(), "{bad}");
        let w = Target {
            platform: Platform::Wns,
            ..up(bad)
        };
        assert!(!w.ok(), "{bad}");
    }
}

#[test]
fn unifiedpush_targets_on_one_host_share_a_host_digest() {
    let a = up("https://NTFY.sh:443/one?up=1").host_digest().unwrap();
    assert_eq!(a, up("https://ntfy.sh/two").host_digest().unwrap());
    assert_ne!(a, up("https://ntfy.example/one").host_digest().unwrap());
    assert_ne!(a, up("https://ntfy.sh:8443/one").host_digest().unwrap());
    assert_eq!(target().host_digest(), None);
}

fn revoke(device: &SigningKey, before_ms: i64) -> Revoke {
    Revoke {
        v: REVOKE_VERSION,
        audience: AUD.into(),
        group: [7; 32],
        device: device.verifying_key().to_bytes(),
        target: target(),
        receipt: receipt_for(device, &target(), &keys(), NOW - 10_000),
        before_ms,
        at_ms: NOW,
    }
}

#[test]
fn a_revoke_needs_the_device_key_and_its_receipt() {
    let device = key(1);
    let r = verify_revoke(&revoke(&device, NOW).sign(&device), AUD, &keys(), NOW).unwrap();
    assert_eq!(r.before_ms, NOW);
    assert_eq!(r.device, device.verifying_key().to_bytes());

    let stranger = key(9);
    assert_eq!(
        verify_revoke(&revoke(&device, NOW).sign(&stranger), AUD, &keys(), NOW),
        Err(WireError::BadSignature)
    );
    let unenrolled = Revoke {
        device: stranger.verifying_key().to_bytes(),
        ..revoke(&device, NOW)
    };
    assert_eq!(
        verify_revoke(&unenrolled.sign(&stranger), AUD, &keys(), NOW),
        Err(WireError::BadReceipt)
    );
    let foreign = Revoke {
        audience: "other.example".into(),
        ..revoke(&device, NOW)
    };
    assert_eq!(
        verify_revoke(&foreign.sign(&device), AUD, &keys(), NOW),
        Err(WireError::WrongAudience)
    );
    assert_eq!(
        verify_revoke(
            &revoke(&device, NOW).sign(&device),
            AUD,
            &keys(),
            NOW + SKEW_MS + 1
        ),
        Err(WireError::Stale)
    );
    assert_eq!(
        verify_revoke(
            &revoke(&device, NOW + SKEW_MS + 1).sign(&device),
            AUD,
            &keys(),
            NOW
        ),
        Err(WireError::BadWindow)
    );
    let wrong_version = Revoke {
        v: 2,
        ..revoke(&device, NOW)
    };
    assert_eq!(
        verify_revoke(&wrong_version.sign(&device), AUD, &keys(), NOW),
        Err(WireError::UnknownVersion)
    );
    let as_register = sign(&device, REGISTER_CONTEXT, encode(&revoke(&device, NOW)));
    assert_eq!(
        verify_revoke(&as_register, AUD, &keys(), NOW),
        Err(WireError::BadSignature)
    );
}

#[test]
fn a_verified_push_names_its_capability_start() {
    let v = verify_push(&good_push(), AUD, &keys(), NOW).unwrap();
    assert_eq!(v.not_before_ms, NOW - 1000);
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_the_revoke_check(
        b in proptest::collection::vec(any::<u8>(), 0..600)
    ) {
        let _ = verify_revoke(&b, AUD, &keys(), NOW);
    }

    #[test]
    fn arbitrary_endpoints_never_panic(s in "\\PC{0,80}") {
        let t = up(&format!("https://{s}"));
        let _ = t.ok();
        let _ = t.digest();
        let _ = t.host_digest();
    }
}

#[test]
fn a_node_identity_signs_the_same_bytes_as_its_key() {
    let device = key(1);
    let identity = baton_identity::Identity::from_secret_bytes(&[1; 32]);
    let c = capability(&device, &key(2));
    assert_eq!(c.sign(&device), c.sign(&identity));
    assert_eq!(
        register(&device).sign(&device),
        register(&device).sign(&identity)
    );
    let cap = c.sign(&identity);
    assert!(verify_capability(&cap, AUD, &keys(), NOW).is_ok());
}

#[test]
fn receipts_and_challenges_are_pinned_for_other_implementations() {
    let device = key(1);
    let r = receipt_for(&device, &target(), &keys(), NOW - 10_000);
    assert_eq!(
        blake3::hash(&r.encode()).to_hex().to_string(),
        blake3::hash(&{
            let mut v = vec![REGISTER_VERSION];
            let mut t = Vec::new();
            let mut n = ((NOW - 10_000 + 1000) as u64) << 1;
            loop {
                let b = (n & 0x7f) as u8;
                n >>= 7;
                if n == 0 {
                    t.push(b);
                    break;
                }
                t.push(b | 0x80);
            }
            v.extend(t);
            v.extend(r.mac);
            v
        })
        .to_hex()
        .to_string()
    );
    let ch = Challenge {
        issued_ms: NOW,
        code: [9; CODE_LEN],
    };
    let bytes = encode_challenge(&ch);
    assert_eq!(bytes[0], CHALLENGE_KIND);
    assert_eq!(&bytes[1..9], &NOW.to_be_bytes());
    assert_eq!(decode_challenge(&bytes), Ok(ch));
}

#[test]
fn a_node_reads_a_capability_without_the_binding_key() {
    let device = key(1);
    let cap = capability(&device, &key(2)).sign(&device);
    let c = open_capability(&cap).unwrap();
    assert_eq!(c.sender, key(2).verifying_key().to_bytes());
    let forged = capability(&device, &key(2)).sign(&key(3));
    assert_eq!(open_capability(&forged), Err(WireError::BadSignature));
    let mut flipped = cap.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(open_capability(&flipped).is_err());
    let mut longer = cap.clone();
    longer.push(0);
    assert_eq!(open_capability(&longer), Err(WireError::Malformed));
    assert_eq!(
        open_capability(&vec![0; MAX_CAPABILITY + 1]),
        Err(WireError::TooLarge)
    );
    let mut v2 = capability(&device, &key(2));
    v2.v = 2;
    assert_eq!(
        open_capability(&v2.sign(&device)),
        Err(WireError::UnknownVersion)
    );
}

#[test]
fn platforms_map_from_rowboat_registrations() {
    use rowboat_push::Platform as R;
    assert_eq!(Platform::from_rowboat(R::Apns), Some(Platform::Apns));
    assert_eq!(
        Platform::from_rowboat(R::ApnsSandbox),
        Some(Platform::ApnsSandbox)
    );
    assert_eq!(Platform::from_rowboat(R::Fcm), Some(Platform::Fcm));
    assert_eq!(
        Platform::from_rowboat(R::UnifiedPush),
        Some(Platform::UnifiedPush)
    );
    assert_eq!(Platform::from_rowboat(R::Link), None);
    assert_eq!(encode(&Platform::UnifiedPush), vec![4]);
    assert_eq!(encode(&Platform::Wns), vec![3]);
    assert_eq!(encode(&Priority::Normal), vec![1]);
}
