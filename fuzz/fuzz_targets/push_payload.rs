#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_push::fuzz::{decode_plaintext, encode_plaintext};
use rowboat_push::{PushSecret, Registration, open};

fuzz_target!(|data: &[u8]| {
    let key = PushSecret::from_bytes(&[7u8; 32]).expect("a fixed seed");
    let _ = open(&key, &[1u8; 32], data);
    if let Ok(n) = decode_plaintext(data) {
        assert_eq!(encode_plaintext(&n).as_slice(), data);
    }
    if let Ok(r) = Registration::decode(data) {
        assert_eq!(r.encode(), data);
    }
    if let Ok(payload) = rowboat_push_send_link::decode_frame(data) {
        assert!(!payload.is_empty() && payload.len() + 5 == data.len());
    }
});
