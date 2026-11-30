use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use proptest::prelude::*;

use super::*;

#[test]
fn spellings_are_the_portals() {
    let key = [7u8; 32];
    let k = wire::key_text(&key);
    assert_eq!(k.len(), 52);
    assert_eq!(k, k.to_ascii_lowercase());
    assert_eq!(
        BASE32_NOPAD
            .decode(k.to_ascii_uppercase().as_bytes())
            .unwrap(),
        key
    );
    assert_eq!(wire::nonce_text(&[1; 16]).len(), 26);
    assert_eq!(wire::group_text(&[0xfb; 32]).len(), 43);
    assert!(!wire::group_text(&[0xfb; 32]).contains(['+', '/', '=']));
}

#[test]
fn the_signature_covers_the_six_lines_and_verifies_strictly() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let body = br#"{"group":"x","services":["relay"]}"#;
    let headers = wire::sign(
        &key,
        "POST",
        wire::TICKETS,
        body,
        1_800_000_000_000,
        &[3; 16],
    );
    let get = |n: &str| headers.iter().find(|(h, _)| *h == n).unwrap().1.clone();
    let text = format!(
        "hallway-reqsig/v1\nPOST\n/api/v1/tickets\n1800000000000\n{}\n{}",
        get(wire::HEADER_NONCE),
        data_encoding::HEXLOWER.encode(&<sha2::Sha256 as sha2::Digest>::digest(body))
    );
    assert_eq!(
        wire::canonical(
            "POST",
            wire::TICKETS,
            1_800_000_000_000,
            &get(wire::HEADER_NONCE),
            body
        ),
        text
    );
    let sig: [u8; 64] = BASE64URL_NOPAD
        .decode(get(wire::HEADER_SIGNATURE).as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(get(wire::HEADER_SIGNATURE).len(), 86);
    let vk = VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    vk.verify_strict(text.as_bytes(), &Signature::from_bytes(&sig))
        .unwrap();
    assert!(
        vk.verify_strict(
            text.replace("POST", "GET").as_bytes(),
            &Signature::from_bytes(&sig)
        )
        .is_err()
    );
    assert_eq!(get(wire::HEADER_TIME), "1800000000000");
}

#[test]
fn request_ids_follow_the_portals_digest() {
    let a = wire::request_id(&[1; 32], &[2; 16]);
    assert_ne!(a, wire::request_id(&[1; 32], &[3; 16]));
    assert_ne!(a, wire::request_id(&[4; 32], &[2; 16]));
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut h, b"hallway-portal/ticket-request\0");
    sha2::Digest::update(&mut h, 32u64.to_be_bytes());
    sha2::Digest::update(&mut h, [1u8; 32]);
    sha2::Digest::update(&mut h, 16u64.to_be_bytes());
    sha2::Digest::update(&mut h, [2u8; 16]);
    assert_eq!(a[..], sha2::Digest::finalize(h)[..16]);
    let text = data_encoding::HEXLOWER.encode(&a);
    assert_eq!(wire::parse_request(&text), Some(a));
    assert_eq!(wire::parse_request(&text.to_ascii_uppercase()), None);
    assert_eq!(wire::parse_request(&text[..30]), None);
}

#[test]
fn tickets_have_one_spelling() {
    let t = BASE64URL_NOPAD.encode(&[0xfb; 40]);
    assert_eq!(wire::parse_ticket(&t), Some(vec![0xfb; 40]));
    assert_eq!(wire::parse_ticket(&format!("{t}=")), None);
    assert_eq!(
        wire::parse_ticket(&data_encoding::BASE64.encode(&[0xfb; 40])),
        None
    );
    assert_eq!(wire::parse_ticket("!"), None);
}

#[test]
fn endpoints_are_https_origins_or_loopback() {
    assert!(endpoint_ok("https://portal.example.com"));
    assert!(endpoint_ok("https://portal.example.com:8443/"));
    assert!(endpoint_ok("http://127.0.0.1:9000"));
    assert!(!endpoint_ok("http://portal.example.com"));
    assert!(!endpoint_ok("https://portal.example.com/api"));
    assert!(!endpoint_ok("https://user:pw@portal.example.com"));
    assert!(!endpoint_ok("https://portal.example.com/?a=1"));
    assert!(!endpoint_ok("portal.example.com"));
}

#[test]
fn labels_are_cut_and_cleaned() {
    assert_eq!(label_of(Some("Laptop\n\u{7}")), Some("Laptop".into()));
    assert_eq!(label_of(Some(&"x".repeat(100))).unwrap().len(), MAX_LABEL);
    assert_eq!(label_of(Some("  ")), None);
    assert_eq!(label_of(None), None);
}

#[test]
fn sessions_never_show_their_cookie() {
    let s = PortalSession {
        cookie: "__Host-session=secret-token".into(),
        account: "acct".into(),
    };
    assert!(!format!("{s:?}").contains("secret"));
}

#[test]
fn a_bad_endpoint_builds_no_source() {
    let r = HttpTickets::new(
        PortalConfig::new("http://portal.example.com", [1; 32]),
        Zeroizing::new([2; 32]),
        [3; 32],
        Arc::new(|| 0),
    );
    assert_eq!(r.err(), Some(Setup::Endpoint));
}

proptest! {
    #[test]
    fn answer_decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = serde_json::from_slice::<wire::Answer>(&bytes);
        let _ = wire::refusal(&bytes);
        let s = String::from_utf8_lossy(&bytes);
        let _ = wire::parse_request(&s);
        let _ = wire::parse_ticket(&s);
    }
}
