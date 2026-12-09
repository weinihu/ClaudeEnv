use claudeenv_core::health::{
    HealthController, HealthState, RouteEvidence, WitnessObservation, WitnessProvider,
};
use std::{net::IpAddr, time::Duration};
fn ev() -> RouteEvidence {
    let ip: IpAddr = "203.0.113.1".parse().unwrap();
    RouteEvidence {
        socks5_connect: true,
        proxy_dns: true,
        witnesses: [
            WitnessObservation {
                provider: WitnessProvider::ProviderA,
                https: true,
                exit_ip: ip,
            },
            WitnessObservation {
                provider: WitnessProvider::ProviderB,
                https: true,
                exit_ip: ip,
            },
        ],
    }
}
#[tokio::test]
async fn starts_closed_and_valid_evidence_opens() {
    let h = HealthController::new(Duration::from_secs(1), None).unwrap();
    assert_eq!(h.state(), HealthState::Closed);
    let t = h.begin_activation().unwrap();
    h.verify(t, ev()).unwrap();
    assert_eq!(h.state(), HealthState::Protected);
}
#[tokio::test]
async fn trip_rejects_renewal_and_recovery_requires_fresh_evidence() {
    let h = HealthController::new(Duration::from_secs(1), None).unwrap();
    let t = h.begin_activation().unwrap();
    h.verify(t, ev()).unwrap();
    h.trip();
    assert!(h.renew(t, ev()).is_err());
    let r = h.begin_recovery().unwrap();
    let mut bad = ev();
    bad.proxy_dns = false;
    assert!(h.verify(r, bad).is_err());
    assert_eq!(h.state(), HealthState::Tripped);
}
#[tokio::test]
async fn lease_expires_without_traffic() {
    let h = HealthController::new(Duration::from_millis(30), None).unwrap();
    let mut rx = h.subscribe();
    let t = h.begin_activation().unwrap();
    h.verify(t, ev()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while *rx.borrow() != HealthState::Tripped {
            rx.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn transitions_before_subscription_are_retained() {
    let h = HealthController::new(Duration::from_secs(1), None).unwrap();
    let t = h.begin_activation().unwrap();
    h.verify(t, ev()).unwrap();
    assert_eq!(h.subscribe().state(), HealthState::Protected);
}

#[tokio::test]
async fn evidence_checks_all_required_observations_and_expected_exit() {
    let expected = "203.0.113.1".parse().unwrap();
    let h = HealthController::new(Duration::from_secs(1), Some(expected)).unwrap();
    let mut bad = ev();
    bad.socks5_connect = false;
    let t = h.begin_activation().unwrap();
    assert!(h.verify(t, bad).is_err());
    let t = h.begin_activation().unwrap();
    let mut bad = ev();
    bad.proxy_dns = false;
    assert!(h.verify(t, bad).is_err());
    let t = h.begin_activation().unwrap();
    let mut bad = ev();
    bad.witnesses[1].https = false;
    assert!(h.verify(t, bad).is_err());
    let t = h.begin_activation().unwrap();
    let mut bad = ev();
    bad.witnesses[1].provider = WitnessProvider::ProviderA;
    assert!(h.verify(t, bad).is_err());
    let t = h.begin_activation().unwrap();
    let mut bad = ev();
    bad.witnesses[1].exit_ip = "203.0.113.2".parse().unwrap();
    assert!(h.verify(t, bad).is_err());
    let t = h.begin_activation().unwrap();
    let mut bad = ev();
    bad.witnesses[0].exit_ip = "203.0.113.2".parse().unwrap();
    bad.witnesses[1].exit_ip = "203.0.113.2".parse().unwrap();
    assert!(h.verify(t, bad).is_err());
}

#[tokio::test]
async fn renewal_requires_fresh_evidence_and_expires() {
    let h = HealthController::new(Duration::from_millis(80), None).unwrap();
    let t = h.begin_activation().unwrap();
    h.verify(t, ev()).unwrap();
    h.renew(t, ev()).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(h.renew(t, ev()).is_ok());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(h.renew(t, ev()).is_err());
    assert_eq!(h.state(), HealthState::Tripped);
}

#[tokio::test]
async fn trip_invalidates_old_attempt_and_recovery_uses_new_generation() {
    let h = HealthController::new(Duration::from_secs(1), None).unwrap();
    let old = h.begin_activation().unwrap();
    h.trip();
    assert!(h.verify(old, ev()).is_err());
    let recovery = h.begin_recovery().unwrap();
    assert!(h.verify(old, ev()).is_err());
    h.verify(recovery, ev()).unwrap();
    assert_eq!(h.state(), HealthState::Protected);
}

#[tokio::test]
async fn invalid_runtime_evidence_trips_the_current_protected_session() {
    let health = HealthController::new(Duration::from_secs(5), None).unwrap();
    let token = health.begin_activation().unwrap();
    health.verify(token, ev()).unwrap();
    let mut updates = health.subscribe();
    let mut failed = ev();
    failed.proxy_dns = false;

    assert!(health.renew(token, failed).is_err());
    assert_eq!(health.state(), HealthState::Tripped);
    updates.changed().await.unwrap();
    assert_eq!(updates.state(), HealthState::Tripped);
}

#[tokio::test]
async fn stale_renewal_does_not_trip_a_new_recovered_session() {
    let health = HealthController::new(Duration::from_secs(5), None).unwrap();
    let old_session = health.begin_activation().unwrap();
    health.verify(old_session, ev()).unwrap();
    health.trip();
    let recovery = health.begin_recovery().unwrap();
    health.verify(recovery, ev()).unwrap();

    assert!(health.renew(old_session, ev()).is_err());
    assert_eq!(health.state(), HealthState::Protected);
}

#[tokio::test]
async fn renewal_with_mismatched_witness_ips_trips() {
    let health = HealthController::new(Duration::from_secs(5), None).unwrap();
    let token = health.begin_activation().unwrap();
    health.verify(token, ev()).unwrap();
    let mut updates = health.subscribe();
    let mut evidence = ev();
    evidence.witnesses[1].exit_ip = "203.0.113.2".parse().unwrap();
    assert!(health.renew(token, evidence).is_err());
    updates.changed().await.unwrap();
    assert_eq!(updates.state(), HealthState::Tripped);
}

#[tokio::test]
async fn renewal_with_wrong_expected_ip_trips() {
    let health =
        HealthController::new(Duration::from_secs(5), Some("203.0.113.2".parse().unwrap()))
            .unwrap();
    let token = health.begin_activation().unwrap();
    // Open with matching route evidence, then test a changed exit against the same expected address.
    let mut initial = ev();
    initial.witnesses[0].exit_ip = "203.0.113.2".parse().unwrap();
    initial.witnesses[1].exit_ip = "203.0.113.2".parse().unwrap();
    health.verify(token, initial).unwrap();
    let mut updates = health.subscribe();
    assert!(health.renew(token, ev()).is_err());
    updates.changed().await.unwrap();
    assert_eq!(updates.state(), HealthState::Tripped);
}
