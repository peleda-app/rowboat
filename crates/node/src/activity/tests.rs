use super::*;

#[test]
fn stamps_rise_even_when_the_clock_does_not() {
    let a = Activities::default();
    assert_eq!(a.stamp(1_000), 1_000);
    assert_eq!(a.stamp(1_000), 1_001);
    assert_eq!(a.stamp(900), 1_002, "a clock that went back");
    assert_eq!(a.stamp(5_000), 5_000);
}

#[test]
fn publishing_is_on_until_turned_off() {
    let a = Activities::default();
    assert!(a.publishing());
    assert!(!a.live.load(Ordering::SeqCst));
}

#[tokio::test]
async fn subscribers_hear_events_and_lag_without_holding_anyone_up() {
    use futures::StreamExt;
    let a = Activities::default();
    let mut slow = a.subscribe();
    let event = ActivityEvent::Received {
        from: "a".repeat(52),
        view: None,
        expires_at: 7,
    };
    for _ in 0..ACTIVITY_EVENT_BUFFER + 3 {
        let _ = a.events.send(event.clone());
    }
    assert_eq!(slow.next().await, Some(ActivityEvent::Lagged { missed: 3 }));
    assert_eq!(slow.next().await, Some(event));
}
