//! Nameservers by IP address.
//!
//! The registry hands out the [`Nameserver`] for an address, building it on
//! first use. Nameservers share their statistics between clones, so every
//! caller which gets the same address sees (and contributes to) the same
//! health and round trip history.

use std::{
    collections::HashMap,
    future::{Ready, ready},
    net::IpAddr,
    sync::Arc,
    task::{Context, Poll},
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

#[derive(Debug, Clone)]
pub struct NameserverRegistry {
    inner: Arc<RegistryInner>,
}

#[derive(Debug)]
struct RegistryInner {
    channels: ChannelManager,
    profile: Option<NameserverProfile>,
    servers: Mutex<HashMap<IpAddr, Nameserver>>,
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
                servers: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Register a nameserver, replacing any existing one at the same address.
    pub fn insert(&self, nameserver: Nameserver) {
        self.inner
            .servers
            .lock()
            .insert(nameserver.address(), nameserver);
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
        if let Some(nameserver) = servers.get(&address) {
            return Ok(nameserver.clone());
        }

        let Some(profile) = &self.inner.profile else {
            return Err(DnsClientError::Unavailable(format!(
                "no nameserver configured for {address}"
            )));
        };

        let config = NameserverConfig::new(address, profile.transports.clone(), profile.policy)
            .with_health(profile.health);
        let nameserver = Nameserver::new(&config, &self.inner.channels)?;
        servers.insert(address, nameserver.clone());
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
}
