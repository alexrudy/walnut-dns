//! Nameservers by IP address.
//!
//! The registry hands out the [`Nameserver`] for an address, building it on
//! first use. Nameservers share their statistics between clones, so every
//! caller which gets the same address sees (and contributes to) the same
//! health and round trip history.

use crate::telemetry;
use ::metrics::{counter, gauge};
use std::{
    collections::HashMap,
    future::{Ready, ready},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};

use parking_lot::Mutex;

use super::{HealthConfig, Nameserver, NameserverConfig, TransportConfig, TransportPolicy};
use crate::client::DnsClientError;
use crate::client::channel::ChannelManager;

/// How to reach a nameserver which has not been configured individually,
/// such as an authoritative server discovered during recursion.
#[derive(Debug, Clone)]
pub struct NameserverProfile {
    pub transports: Vec<TransportConfig>,
    pub policy: TransportPolicy,
    pub health: HealthConfig,
}

impl NameserverProfile {
    pub fn new(transports: Vec<TransportConfig>, policy: TransportPolicy) -> Self {
        Self {
            transports,
            policy,
            health: HealthConfig::default(),
        }
    }

    pub fn with_health(mut self, health: HealthConfig) -> Self {
        self.health = health;
        self
    }

    /// UDP with TCP fallback on the standard port: what a recursor needs.
    pub fn plain() -> Self {
        Self::new(
            vec![TransportConfig::udp(), TransportConfig::tcp()],
            TransportPolicy::PlainFirst,
        )
    }
}

/// How many discovered nameservers a registry keeps by default.
pub const DEFAULT_CAPACITY: usize = 4096;

/// The registry's bookkeeping for one nameserver.
#[derive(Debug)]
struct Entry {
    nameserver: Nameserver,
    last_used: Instant,
    /// Configured by the caller, rather than built from the profile on
    /// demand. Pinned nameservers are never evicted.
    pinned: bool,
}

/// A registry of nameservers by address.
///
/// Nameservers built from the profile (the ones discovered while recursing)
/// are kept up to a capacity, and the least recently used are dropped to make
/// room, so a resolver which talks to the whole internet does not grow
/// without bound. Dropping a nameserver forgets what was learned about it
/// (round trip times, failures) and closes its idle connections; requests in
/// flight keep theirs until they finish. Nameservers inserted explicitly with
/// [`insert`](Self::insert) are pinned: they are never evicted and do not
/// count against the capacity.
#[derive(Debug, Clone)]
pub struct NameserverRegistry {
    inner: Arc<RegistryInner>,
}

#[derive(Debug)]
struct RegistryInner {
    channels: ChannelManager,
    profile: Option<NameserverProfile>,
    capacity: AtomicUsize,
    servers: Mutex<HashMap<IpAddr, Entry>>,
}

impl NameserverRegistry {
    /// A registry which only knows the nameservers inserted into it.
    pub fn new(channels: ChannelManager) -> Self {
        Self::build(channels, None)
    }

    /// A registry which builds a nameserver from `profile` for any address it
    /// has not seen before.
    pub fn with_profile(channels: ChannelManager, profile: NameserverProfile) -> Self {
        Self::build(channels, Some(profile))
    }

    fn build(channels: ChannelManager, profile: Option<NameserverProfile>) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                channels,
                profile,
                capacity: AtomicUsize::new(DEFAULT_CAPACITY),
                servers: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Keep at most `capacity` discovered nameservers (at least one).
    pub fn with_capacity(self, capacity: usize) -> Self {
        self.inner
            .capacity
            .store(capacity.max(1), Ordering::Relaxed);
        self
    }

    /// Register a nameserver, replacing any existing one at the same address.
    /// It is pinned: never evicted.
    pub fn insert(&self, nameserver: Nameserver) {
        let mut servers = self.inner.servers.lock();
        servers.insert(
            nameserver.address(),
            Entry {
                nameserver,
                last_used: Instant::now(),
                pinned: true,
            },
        );
        gauge!(telemetry::REGISTRY_SIZE).set(servers.len() as f64);
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.inner.servers.lock().contains_key(&address)
    }

    pub fn len(&self) -> usize {
        self.inner.servers.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The nameserver at `address`.
    pub fn get(&self, address: IpAddr) -> Result<Nameserver, DnsClientError> {
        let mut servers = self.inner.servers.lock();
        if let Some(entry) = servers.get_mut(&address) {
            entry.last_used = Instant::now();
            return Ok(entry.nameserver.clone());
        }

        let Some(profile) = &self.inner.profile else {
            return Err(DnsClientError::Unavailable(format!(
                "no nameserver configured for {address}"
            )));
        };

        let config = NameserverConfig::new(address, profile.transports.clone(), profile.policy)
            .with_health(profile.health);
        let nameserver = Nameserver::new(&config, &self.inner.channels)?;

        // Make room first, so the newcomer is never the one evicted.
        let capacity = self.inner.capacity.load(Ordering::Relaxed);
        while servers.values().filter(|e| !e.pinned).count() >= capacity {
            let oldest = servers
                .iter()
                .filter(|(_, e)| !e.pinned)
                .min_by_key(|(_, e)| e.last_used)
                .map(|(address, _)| *address);
            match oldest {
                Some(oldest) => {
                    servers.remove(&oldest);
                    counter!(telemetry::REGISTRY_EVICTIONS).increment(1);
                }
                None => break,
            };
        }

        servers.insert(
            address,
            Entry {
                nameserver: nameserver.clone(),
                last_used: Instant::now(),
                pinned: false,
            },
        );
        gauge!(telemetry::REGISTRY_SIZE).set(servers.len() as f64);
        Ok(nameserver)
    }
}

impl tower::Service<IpAddr> for NameserverRegistry {
    type Response = Nameserver;
    type Error = DnsClientError;
    type Future = Ready<Result<Nameserver, DnsClientError>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, address: IpAddr) -> Self::Future {
        ready(self.get(address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_address_without_profile_is_unavailable() {
        let registry = NameserverRegistry::new(ChannelManager::default());
        let error = registry.get("192.0.2.1".parse().unwrap()).unwrap_err();
        assert!(matches!(error, DnsClientError::Unavailable(_)), "{error:?}");
    }

    #[tokio::test]
    async fn profile_builds_and_caches_nameservers() {
        let registry = NameserverRegistry::with_profile(
            ChannelManager::default(),
            NameserverProfile::new(vec![TransportConfig::udp()], TransportPolicy::PlainFirst),
        );
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(registry.is_empty());

        let first = registry.get(address).unwrap();
        assert_eq!(first.address(), address);
        assert_eq!(registry.len(), 1);

        // The second lookup shares state with the first.
        let second = registry.get(address).unwrap();
        assert_eq!(registry.len(), 1);
        first.slots[0].monitor().fail();
        assert_eq!(
            second.stats().unwrap().priority(),
            super::super::PriorityTier::Failing
        );
    }

    fn discovered(capacity: usize) -> NameserverRegistry {
        NameserverRegistry::with_profile(
            ChannelManager::default(),
            NameserverProfile::new(vec![TransportConfig::udp()], TransportPolicy::PlainFirst),
        )
        .with_capacity(capacity)
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[tokio::test]
    async fn discovered_nameservers_are_bounded() {
        let registry = discovered(3);
        for n in 1..=10 {
            registry.get(ip(n)).unwrap();
            assert!(registry.len() <= 3);
        }
        assert_eq!(registry.len(), 3);
        // The newest survive.
        assert!(registry.contains(ip(10)));
        assert!(!registry.contains(ip(1)));
    }

    #[tokio::test]
    async fn the_least_recently_used_is_evicted() {
        let registry = discovered(3);
        for n in 1..=3 {
            registry.get(ip(n)).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        // Using the oldest makes it the newest.
        registry.get(ip(1)).unwrap();
        registry.get(ip(4)).unwrap();
        assert!(registry.contains(ip(1)));
        assert!(!registry.contains(ip(2)));
        assert!(registry.contains(ip(3)));
        assert!(registry.contains(ip(4)));
    }

    #[tokio::test]
    async fn eviction_forgets_but_holders_keep_working() {
        let registry = discovered(1);
        let held = registry.get(ip(1)).unwrap();
        registry.get(ip(2)).unwrap();
        assert!(!registry.contains(ip(1)));
        // A caller still holding the evicted nameserver can use it; a later
        // get builds a fresh one with no shared history.
        held.slots[0].monitor().fail();
        let fresh = registry.get(ip(1)).unwrap();
        assert_ne!(
            fresh.stats().unwrap().priority(),
            super::super::PriorityTier::Failing
        );
    }

    #[tokio::test]
    async fn inserted_nameservers_are_pinned() {
        let registry = discovered(2);
        registry.insert(Nameserver::empty(ip(200)));
        for n in 1..=10 {
            registry.get(ip(n)).unwrap();
        }
        assert!(registry.contains(ip(200)));
        // Two discovered plus the pinned one.
        assert_eq!(registry.len(), 3);
    }

    #[tokio::test]
    async fn size_and_evictions_are_reported() {
        use crate::telemetry::{REGISTRY_EVICTIONS, REGISTRY_SIZE, capture};
        let (_, metrics) = capture::record(async {
            let registry = discovered(2);
            for n in 1..=5 {
                registry.get(ip(n)).unwrap();
            }
        })
        .await;
        assert_eq!(metrics.counter(REGISTRY_EVICTIONS, &[]), 3);
        assert_eq!(metrics.gauge(REGISTRY_SIZE, &[]), Some(2.0));
    }
}
