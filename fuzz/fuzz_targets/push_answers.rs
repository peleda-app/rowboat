#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((status, body)) = data.split_at_checked(2) else {
        return;
    };
    let status = u16::from_be_bytes([status[0], status[1]]);
    let _ = rowboat_push_send_apns::fuzz_answers(status, body);
    let _ = rowboat_push_send_fcm::fuzz_answers(status, body);
});
