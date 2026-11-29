#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_push_gateway::*;

const AUD: &str = "alerts.example";
const NOW: i64 = 1_800_000_000_000;

fuzz_target!(|data: &[u8]| {
    let keys = BindingKeys::new([42; 32], Some([43; 32]));
    let _ = verify_register(data, AUD, NOW);
    let _ = verify_confirm(data, AUD, &keys, NOW);
    let _ = verify_capability(data, AUD, &keys, NOW);
    let _ = verify_push(data, AUD, &keys, NOW);
    let _ = verify_revoke(data, AUD, &keys, NOW);
    if let Ok(c) = open_capability(data) {
        let _ = c.target.ok();
        let _ = c.target.digest();
        let _ = c.target.host_digest();
    }
    if let Ok(r) = decode_receipt(data) {
        assert_eq!(r.encode(), data);
    }
    if let Ok(c) = decode_challenge(data) {
        assert_eq!(encode_challenge(&c).as_slice(), data);
    }
    let _ = sealed_shape_ok(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let t = Target {
            platform: Platform::UnifiedPush,
            token: s.to_owned(),
            topic: None,
        };
        let _ = t.ok();
        let _ = t.digest();
        let _ = t.host_digest();
    }
});
