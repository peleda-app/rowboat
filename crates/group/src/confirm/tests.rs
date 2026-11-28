use super::*;
use crate::fixtures::{group, store};

const DAY: i64 = 24 * 60 * 60 * 1000;

#[tokio::test]
async fn silence_grows_on_the_monotonic_clock_and_a_confirmation_resets_it() {
    let s = store();
    let c = Confirmation::load(s.clone(), group(), 0, 1_000)
        .await
        .unwrap();
    let st = c.status(0, 14 * DAY as u64);
    assert!(!st.confirmed && !st.locked && st.silence_ms == 0);
    let limit = 14 * DAY as u64;
    assert!(
        !c.status(14 * DAY - 1, limit).locked,
        "not before the limit"
    );
    assert!(c.status(14 * DAY, limit).locked, "at exactly the limit");
    assert!(!c.status(14 * DAY, 0).locked, "0 turns it off");
    c.confirm(14 * DAY, 2_000).await.unwrap();
    let st = c.status(14 * DAY, limit);
    assert!(st.confirmed && !st.locked && st.silence_ms == 0);
    assert_eq!(
        c.silence_ms(14 * DAY - 5),
        0,
        "a reading going back adds nothing"
    );
}

#[tokio::test]
async fn a_restart_keeps_the_silence_and_a_wall_clock_rollback_adds_nothing() {
    let s = store();
    let limit = 14 * DAY as u64;
    let wall = 10 * DAY;
    let c = Confirmation::load(s.clone(), group(), 500, wall)
        .await
        .unwrap();
    c.save(500 + 13 * DAY, wall + 13 * DAY).await.unwrap();
    drop(c);

    let back = Confirmation::load(s.clone(), group(), 7, wall)
        .await
        .unwrap();
    assert_eq!(
        back.silence_ms(7),
        13 * DAY as u64,
        "a wall clock moved back before the restart neither shortens nor lengthens it"
    );
    assert!(!back.status(7 + DAY - 1, limit).locked);
    assert!(
        back.status(7 + DAY, limit).locked,
        "the lock survives a restart"
    );
    back.save(7 + DAY, wall).await.unwrap();

    let later = Confirmation::load(s.clone(), group(), 0, wall + 3 * DAY)
        .await
        .unwrap();
    assert_eq!(
        later.silence_ms(0),
        17 * DAY as u64,
        "time off by a wall clock moving forward counts"
    );
    later.confirm(0, wall).await.unwrap();
    let after = Confirmation::load(s, group(), 0, wall).await.unwrap();
    assert!(after.status(0, limit).confirmed);
    assert_eq!(after.silence_ms(0), 0);
}

#[tokio::test]
async fn a_broken_record_starts_over() {
    let s = store();
    s.put(
        &group(),
        &name(),
        Bytes::from_static(b"\xff\xff"),
        Expect::Any,
    )
    .await
    .unwrap();
    let c = Confirmation::load(s, group(), 0, 0).await.unwrap();
    assert_eq!(c.silence_ms(0), 0);
}

proptest::proptest! {
    #[test]
    fn record_decoder_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..80)) {
        fuzz_decoders(&bytes);
    }

    #[test]
    fn records_round_trip(silence in 0u64.., wall in proptest::prelude::any::<i64>(), confirmed in proptest::prelude::any::<bool>()) {
        let r = ConfirmRecord::new(silence, wall, confirmed);
        proptest::prop_assert_eq!(ConfirmRecord::decode(&r.encode()).unwrap(), r);
    }
}
