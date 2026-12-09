use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthState { Closed, Protected, Tripped }

#[derive(Clone, Debug)]
pub struct RouteEvidence {
    pub socks5_connect: bool,
    pub proxy_dns: bool,
    pub witnesses: [(&'static str, &'static str); 2],
}

struct Inner { generation: u64, state: HealthState, expires: Option<Instant> }

#[derive(Clone)]
pub struct HealthController {
    inner: Arc<Mutex<Inner>>,
    sender: watch::Sender<HealthState>,
    lease: Duration,
    expected_exit: Option<String>,
}

impl HealthController {
    pub fn new(lease: Duration, expected_exit: Option<String>) -> Result<Self, &'static str> {
        if lease.is_zero() { return Err("lease must be positive"); }
        let (sender, receiver) = watch::channel(HealthState::Closed);
        drop(receiver);
        let controller = Self { inner: Arc::new(Mutex::new(Inner { generation: 0, state: HealthState::Closed, expires: None })), sender, lease, expected_exit };
        let inner = Arc::clone(&controller.inner);
        let sender = controller.sender.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let mut state = inner.lock().expect("health state poisoned");
                if state.state == HealthState::Protected && state.expires.is_some_and(|end| Instant::now() >= end) {
                    state.state = HealthState::Tripped;
                    state.expires = None;
                    let _ = sender.send(HealthState::Tripped);
                }
            }
        });
        Ok(controller)
    }

    pub fn subscribe(&self) -> watch::Receiver<HealthState> { self.sender.subscribe() }

    pub fn deploy(&self, evidence: RouteEvidence) -> Result<(), &'static str> {
        if !evidence.socks5_connect || !evidence.proxy_dns || evidence.witnesses[0].0 == evidence.witnesses[1].0 || evidence.witnesses[0].1 != evidence.witnesses[1].1 || self.expected_exit.as_deref().is_some_and(|expected| expected != evidence.witnesses[0].1) {
            return Err("route evidence rejected");
        }
        let mut state = self.inner.lock().expect("health state poisoned");
        if state.state == HealthState::Tripped {
            state.generation = state.generation.wrapping_add(1);
        }
        state.state = HealthState::Protected;
        state.expires = Some(Instant::now() + self.lease);
        let _ = self.sender.send(HealthState::Protected);
        Ok(())
    }

    pub fn renew(&self) -> Result<(), &'static str> {
        let mut state = self.inner.lock().expect("health state poisoned");
        if state.state != HealthState::Protected || state.expires.is_none_or(|end| Instant::now() >= end) { state.state = HealthState::Tripped; state.expires = None; let _ = self.sender.send(HealthState::Tripped); return Err("health lease is not renewable"); }
        state.expires = Some(Instant::now() + self.lease);
        Ok(())
    }

    pub fn trip(&self) {
        let mut state = self.inner.lock().expect("health state poisoned");
        state.generation = state.generation.wrapping_add(1);
        state.state = HealthState::Tripped;
        state.expires = None;
        let _ = self.sender.send(HealthState::Tripped);
    }
}
