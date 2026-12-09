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
    assert_eq!(*h.subscribe().borrow(), HealthState::Protected);
}
