#![no_main]

use baton_core::Timestamp;
use libfuzzer_sys::fuzz_target;
use rowboat_blind::{code, wire};

fuzz_target!(|data: &[u8]| {
    let _ = wire::open(
        data,
        "sync.example.com",
        Timestamp(1_800_000_000_000),
        300_000,
        1 << 21,
    );
    if let Ok(r) = wire::decode_reply(data, 1 << 21) {
        assert_eq!(
            wire::decode_reply(&wire::encode_reply(&r), 1 << 22).ok(),
            Some(r)
        );
    }
    if let Ok(i) = wire::decode_info(data) {
        assert_eq!(wire::decode_info(&wire::encode_info(&i)).ok(), Some(i));
    }
    if let Ok(p) = wire::decode_proof_request(data) {
        assert_eq!(
            wire::decode_proof_request(&wire::encode_proof_request(&p)).ok(),
            Some(p)
        );
    }
    if let Ok(s) = std::str::from_utf8(data)
        && let Some((locator, secret)) = code::parse_code(s)
    {
        assert_eq!(
            code::parse_code(&code::format_code(&locator, &secret)),
            Some((locator, secret))
        );
    }
});
