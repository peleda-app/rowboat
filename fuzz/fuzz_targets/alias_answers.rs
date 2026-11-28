#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    rowboat_aliases_simplelogin::fuzz_answers(data);
    rowboat_aliases_addy::fuzz_answers(data);
    rowboat_aliases_firefox::fuzz_answers(data);
    rowboat_aliases_duck::fuzz_answers(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = rowboat_aliases::check::clean_note(s);
    }
});
