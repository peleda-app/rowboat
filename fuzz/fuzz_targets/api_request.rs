#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_api::{decode_request, encode_request};

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = decode_request(data) {
        assert!(request.check().is_ok());
        let again =
            decode_request(&encode_request(&request)).expect("a decoded request re-encodes");
        assert_eq!(again, request);
        let class = request.class().as_str();
        assert!(
            ["mail-", "notify-", "push-", "group-", "alias-", "pim-"]
                .iter()
                .any(|p| class.starts_with(p))
        );
    }
});
