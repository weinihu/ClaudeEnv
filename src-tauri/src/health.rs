use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthState {
    Closed,
    Verifying,
    Protected,
    Tripped,
    Recovering,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessProvider {
    ProviderA,
    ProviderB,
    ProviderC,
}
#[derive(Clone, Debug)]
pub struct WitnessObservation {
    pub provider: WitnessProvider,
    pub https: bool,
    pub exit_ip: IpAddr,
}
#[derive(Clone, Debug)]
pub struct RouteEvidence {
    pub socks5_connect: bool,
    pub proxy_dns: bool,
    pub witnesses: [WitnessObservation; 2],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationToken {
    generation: u64,
}
struct Inner {
    generation: u64,
    state: HealthState,
    expires: Option<Instant>,
}
pub struct HealthController {
    inner: Arc<Mutex<Inner>>,
    sender: watch::Sender<HealthState>,
    lease: Duration,
    expected_exit: Option<IpAddr>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

pub struct HealthSubscription {
    receiver: watch::Receiver<HealthState>,
}

impl HealthSubscription {
    pub fn state(&self) -> HealthState {
        *self.receiver.borrow()
    }
    pub async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        self.receiver.changed().await
    }
}

impl HealthController {
    pub fn new(lease: Duration, expected_exit: Option<IpAddr>) -> Result<Self, &'static str> {
        if lease.is_zero() {
            return Err("lease must be positive");
        }
        let (sender, _) = watch::channel(HealthState::Closed);
        let (shutdown, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let this = Self {
            inner: Arc::new(Mutex::new(Inner {
                generation: 0,
                state: HealthState::Closed,
                expires: None,
            })),
            sender,
            lease,
            expected_exit,
            shutdown: Some(shutdown),
        };
        let inner = Arc::clone(&this.inner);
        let sender = this.sender.clone();
        let mut changes = this.sender.subscribe();
        tokio::spawn(async move {
            loop {
                let expiry = { inner.lock().unwrap_or_else(|e| e.into_inner()).expires };
                if let Some(deadline) = expiry {
                    tokio::select! { _ = &mut shutdown_rx => break, _ = sleep_until(deadline) => { let mut s = inner.lock().unwrap_or_else(|e| e.into_inner()); if s.expires == Some(deadline) && Instant::now() >= deadline { s.state = HealthState::Tripped; s.expires = None; s.generation = s.generation.wrapping_add(1); sender.send_replace(HealthState::Tripped); } }, _ = changes.changed() => {} }
                } else {
                    tokio::select! { _ = &mut shutdown_rx => break, changed = changes.changed() => if changed.is_err() { break; } }
                }
            }
        });
        Ok(this)
    }
    pub fn subscribe(&self) -> HealthSubscription {
        HealthSubscription {
            receiver: self.sender.subscribe(),
        }
    }
    pub fn state(&self) -> HealthState {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).state
    }
    pub fn begin_activation(&self) -> Result<VerificationToken, &'static str> {
        self.begin(HealthState::Closed, HealthState::Verifying)
    }
    pub fn begin_recovery(&self) -> Result<VerificationToken, &'static str> {
        self.begin(HealthState::Tripped, HealthState::Recovering)
    }
    fn begin(&self, from: HealthState, to: HealthState) -> Result<VerificationToken, &'static str> {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if s.state != from {
            return Err("invalid health transition");
        }
        s.generation = s.generation.wrapping_add(1);
        s.state = to;
        s.expires = None;
        let token = VerificationToken {
            generation: s.generation,
        };
        self.sender.send_replace(to);
        Ok(token)
    }
    pub fn verify(
        &self,
        token: VerificationToken,
        evidence: RouteEvidence,
    ) -> Result<(), &'static str> {
        let valid = evidence.socks5_connect
            && evidence.proxy_dns
            && evidence.witnesses[0].https
            && evidence.witnesses[1].https
            && evidence.witnesses[0].provider != evidence.witnesses[1].provider
            && evidence.witnesses[0].exit_ip == evidence.witnesses[1].exit_ip
            && self
                .expected_exit
                .is_none_or(|ip| ip == evidence.witnesses[0].exit_ip);
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if s.generation != token.generation
            || !matches!(s.state, HealthState::Verifying | HealthState::Recovering)
        {
            return Err("stale verification");
        }
        if !valid {
            s.state = if s.state == HealthState::Recovering {
                HealthState::Tripped
            } else {
                HealthState::Closed
            };
            self.sender.send_replace(s.state);
            return Err("route evidence rejected");
        }
        s.state = HealthState::Protected;
        s.expires = Some(Instant::now() + self.lease);
        self.sender.send_replace(HealthState::Protected);
        Ok(())
    }
    pub fn renew(
        &self,
        token: VerificationToken,
        evidence: RouteEvidence,
    ) -> Result<(), &'static str> {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if s.generation != token.generation
            || s.state != HealthState::Protected
            || s.expires.is_none_or(|d| Instant::now() >= d)
        {
            return Err("health lease is not renewable");
        };
        drop(s);
        if !evidence.socks5_connect
            || !evidence.proxy_dns
            || !evidence.witnesses[0].https
            || !evidence.witnesses[1].https
            || evidence.witnesses[0].provider == evidence.witnesses[1].provider
            || evidence.witnesses[0].exit_ip != evidence.witnesses[1].exit_ip
            || self
                .expected_exit
                .is_some_and(|ip| ip != evidence.witnesses[0].exit_ip)
        {
            return Err("route evidence rejected");
        }
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if s.generation != token.generation || s.state != HealthState::Protected {
            return Err("stale verification");
        };
        if s.expires.is_none_or(|deadline| Instant::now() >= deadline) {
            s.generation = s.generation.wrapping_add(1);
            s.state = HealthState::Tripped;
            s.expires = None;
            self.sender.send_replace(HealthState::Tripped);
            return Err("health lease is not renewable");
        }
        s.expires = Some(Instant::now() + self.lease);
        self.sender.send_replace(HealthState::Protected);
        Ok(())
    }
    pub fn trip(&self) {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        s.generation = s.generation.wrapping_add(1);
        s.state = HealthState::Tripped;
        s.expires = None;
        self.sender.send_replace(HealthState::Tripped);
    }
}

impl Drop for HealthController {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }
}
