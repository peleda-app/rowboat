#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_rules::NotifyRules;

fuzz_target!(|data: &[u8]| {
    rowboat_group::records::fuzz_decoders(data);
    if let Ok(r) = NotifyRules::decode(data) {
        assert_eq!(r.encode(), data);
        assert!(r.check().is_ok());
    }
});
