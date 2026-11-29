#![no_main]

use baton_ticket::{Domain, MAX_TICKET, Subject, Verifier, presentation_message, service};
use libfuzzer_sys::fuzz_target;

const SIGNER: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

fuzz_target!(|data: &[u8]| {
    let domain = Domain::new("fuzz-edge").unwrap();
    let now = 1_800_000_000_000;
    if let Ok(t) = baton_ticket::verify_ticket(&domain, data, &SIGNER, now) {
        assert!(data.len() <= MAX_TICKET);
        assert!(t.check().is_ok());
        assert!(t.not_before <= t.expires_at && now < t.expires_at);
    }
    let v = Verifier::new(&domain, &SIGNER).unwrap();
    let _ = v.check(data, &Subject::Member([1; 32]), service::RELAY, now);
    let _ = v.check_presented(
        data,
        &[0; 32],
        "edge.example.net",
        &[0; 64],
        service::RELAY,
        now,
    );
    let _ = presentation_message(&domain, data, &[0; 32], "edge.example.net");
});
