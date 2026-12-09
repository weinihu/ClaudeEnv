use claudeenv_core::health::{HealthController, HealthState, RouteEvidence};
use std::time::Duration;

fn valid() -> RouteEvidence {
    RouteEvidence {
        socks5_connect: true,
        proxy_dns: true,
        witnesses: [("one", "203.0.113.9"), ("two", "203.0.113.9")],
    }
}

#[tokio::test]
async fn starts_closed_and_valid_evidence_protects() {
    let health = HealthController::new(Duration::from_secs(5), None).unwrap();
    assert_eq!(*health.subscribe().borrow(), HealthState::Closed);
    health.deploy(valid()).unwrap();
    assert_eq!(*health.subscribe().borrow(), HealthState::Protected);
}

#[tokio::test]
async fn lease_expiry_closes_without_traffic() {
    let health = HealthController::new(Duration::from_millis(30), None).unwrap();
    health.deploy(valid()).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(*health.subscribe().borrow(), HealthState::Tripped);
}

#[tokio::test]
async fn mismatched_witnesses_do_not_open_gate() {
    let health = HealthController::new(Duration::from_secs(5), None).unwrap();
    let mut evidence = valid();
    evidence.witnesses[1].1 = "203.0.113.10";
    assert!(health.deploy(evidence).is_err());
    assert_eq!(*health.subscribe().borrow(), HealthState::Closed);
}
