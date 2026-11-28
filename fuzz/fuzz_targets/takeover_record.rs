#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rowboat_group::records::fuzz_takeover(data);
});
