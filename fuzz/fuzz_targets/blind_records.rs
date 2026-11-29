#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_blind::record;

fuzz_target!(|data: &[u8]| {
    if let Ok(t) = record::decode_tenant(data) {
        assert_eq!(
            record::decode_tenant(&record::encode_tenant(&t)).ok(),
            Some(t)
        );
    }
    if let Ok(g) = record::decode_gone(data) {
        assert_eq!(record::decode_gone(&record::encode_gone(&g)).ok(), Some(g));
    }
    if let Ok(r) = record::decode_record(data) {
        assert_eq!(
            record::decode_record(&record::encode_record(&r)).ok(),
            Some(r)
        );
    }
    if let Ok(s) = record::decode_slot(data) {
        assert_eq!(record::decode_slot(&record::encode_slot(&s)).ok(), Some(s));
    }
    if let Ok((t, r)) = record::decode_box(data) {
        assert_eq!(record::encode_box(&t, &r), data);
    }
    if let Ok(c) = record::decode_counters(data) {
        assert_eq!(
            record::decode_counters(&record::encode_counters(&c)).ok(),
            Some(c)
        );
    }
});
