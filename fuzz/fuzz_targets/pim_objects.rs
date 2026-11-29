#![no_main]

use libfuzzer_sys::fuzz_target;
use rowboat_api::CollectionKind;
use rowboat_api::pim::check_object;

fuzz_target!(|data: &[u8]| {
    let _ = check_object(CollectionKind::Calendar, data);
    let _ = check_object(CollectionKind::AddressBook, data);
});
