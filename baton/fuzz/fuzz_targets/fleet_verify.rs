#![no_main]

use baton_fleet::{FleetState, route};
use baton_ticket::Domain;
use libfuzzer_sys::fuzz_target;

const SIGNER: [u8; 32] = [
    0xea, 0x4a, 0x6c, 0x63, 0xe2, 0x9c, 0x52, 0x0a, 0xbe, 0xf5, 0x50, 0x7b, 0x13, 0x2e, 0xc5, 0xf9,
    0x95, 0x47, 0x76, 0xae, 0xbe, 0xbe, 0x7b, 0x92, 0x42, 0x1e, 0xea, 0x69, 0x14, 0x46, 0xd2, 0x2c,
];

fuzz_target!(|data: &[u8]| {
    let domain = Domain::new("fuzz-edge").unwrap();
    if let Ok(f) = baton_fleet::verify_fleet(&domain, data, &SIGNER) {
        assert!(f.check().is_ok());
        let order = route(&domain, &f, data, &[("eu", 10)]);
        assert!(order.iter().all(|(_, s)| s.healthy));
    }
    let mut st = FleetState::new(&domain, &SIGNER, 2).unwrap();
    if st.accept(data).is_err() {
        assert_eq!(st.serial(), 0);
    }
});
