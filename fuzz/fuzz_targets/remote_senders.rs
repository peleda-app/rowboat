#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_remote::RemoteSenders;

fuzz_target!(|data: &[u8]| {
    if let Ok(list) = RemoteSenders::decode(data) {
        assert_eq!(list.encode(), data);
        assert!(list.check().is_ok());
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = list.allows(text);
            let _ = list.with(text, true);
        }
    }
});
