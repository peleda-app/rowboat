use super::*;

#[test]
fn modes_map_both_ways() {
    for mode in [WipeMode::Keys, WipeMode::KeysAndData] {
        assert_eq!(from_api(to_api(mode)), mode);
    }
    assert_eq!(DEFAULT_SELF_LOCK_MS, 14 * 24 * 60 * 60 * 1000);
}

#[test]
fn the_hook_runs_once_per_run_and_only_with_a_wipe() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let hook: WipeHook = {
        let calls = calls.clone();
        Arc::new(move |m| calls.lock().unwrap().push(m))
    };
    let lost = Lost::new(
        Arc::new(crate::ManualClock::at(0)),
        Arc::new(crate::ManualClock::at(0)),
        DEFAULT_SELF_LOCK_MS,
        0,
        Some(hook),
    );
    lost.fire();
    assert!(calls.lock().unwrap().is_empty(), "no wipe, no call");
    *lost.mode.lock().unwrap() = Some(WipeMode::Keys);
    lost.fire();
    lost.fire();
    assert_eq!(*calls.lock().unwrap(), vec![rowboat_api::WipeMode::Keys]);
}

#[test]
fn only_an_equal_or_newer_verified_head_confirms() {
    use rowboat_group::MembershipError as E;
    use rowboat_group::sync::Synced;
    assert!(confirms(&Ok(Synced::Same)));
    assert!(confirms(&Ok(Synced::Received(3))));
    assert!(!confirms(&Ok(Synced::Sent(2))), "an older head");
    assert!(!confirms(&Ok(Synced::Forked)), "a forged or forked head");
    for e in [E::Unverified, E::Fork, E::Malformed, E::Unreachable] {
        assert!(!confirms(&Err(e)));
    }
}

#[test]
fn the_builder_only_lowers_the_stored_limit() {
    let day = DAY_MS as u64;
    assert_eq!(effective_limit(14 * day, 0), 14 * day);
    assert_eq!(effective_limit(0, 0), 0, "off when stored off and no cap");
    assert_eq!(
        effective_limit(0, 14 * day),
        14 * day,
        "a cap turns it back on"
    );
    assert_eq!(effective_limit(30 * day, 14 * day), 14 * day);
    assert_eq!(effective_limit(7 * day, 14 * day), 7 * day);
    assert!(raises(14 * day, 0), "off is the highest limit");
    assert!(raises(14 * day, 15 * day));
    assert!(!raises(14 * day, 7 * day));
    assert!(!raises(0, 7 * day), "from off everything lowers");
    assert!(!raises(0, 0));
}
