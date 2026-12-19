//! Configuration for a [`Nameserver`](super::Nameserver): which transports to
//! use at an address, and how to choose between them.

use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;

use crate::client::endpoint::{Endpoint, Transport};

#[cfg(feature = "tls")]
use crate::client::endpoint::TlsAuth;

/// Policy that controls how a nameserver selects a transport.
///
/// The policy decides which transports are *allowed* and in what order they
/// are *preferred*. Within the preference order, healthier and faster
/// transports are tried first, and transports which have been failing are
/// tried last. A request falls through to the next allowed transport on
/// transport failure, or when a UDP response is truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportPolicy {
    /// Prefer unencrypted transports (UDP, then TCP), falling back to encrypted ones.
    PlainFirst,

    /// Prefer encrypted transports, falling back to plain ones.
    #[default]
    EncryptedFirst,

    /// Only use encrypted transports; never downgrade.
    EncryptedOnly,

    /// Only use stream transports (TCP, TLS, HTTPS): no UDP.
    StreamOnly,
}

impl TransportPolicy {
    /// Is `transport` allowed at all under this policy?
    pub fn allows(&self, transport: &Transport) -> bool {
        match self {
            TransportPolicy::PlainFirst | TransportPolicy::EncryptedFirst => true,
            TransportPolicy::EncryptedOnly => transport.is_encrypted(),
            TransportPolicy::StreamOnly => !matches!(transport, Transport::Udp),
        }
    }

    /// Preference class of `transport`; lower is tried first.
    pub(super) fn class(&self, transport: &Transport) -> u8 {
        match self {
            TransportPolicy::EncryptedFirst => u8::from(!transport.is_encrypted()),
            TransportPolicy::PlainFirst => u8::from(transport.is_encrypted()),
            TransportPolicy::EncryptedOnly | TransportPolicy::StreamOnly => 0,
        }
    }
}

/// A restriction on the transports used for one request, in addition to the
/// nameserver's own [`TransportPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportFilter {
    /// Any transport the policy allows.
    #[default]
    Any,

    /// Only stream transports (TCP, TLS, HTTPS). Responses over a stream are
    /// not open to the off-path spoofing which UDP is.
    StreamOnly,
}

impl TransportFilter {
    pub fn allows(&self, transport: &Transport) -> bool {
        match self {
            TransportFilter::Any => true,
            TransportFilter::StreamOnly => !matches!(transport, Transport::Udp),
        }
    }
}

/// How a nameserver reacts to a transport failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct HealthConfig {
    /// How long a transport which failed stays at the bottom of the order,
    /// before it is given another chance.
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub failure_backoff: Duration,

    /// How long to wait for a response over one transport, covering connecting
    /// and handshaking as well as the response. A transport which times out is
    /// treated as failed, and the nameserver moves on to its next one.
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub request_timeout: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            failure_backoff: Duration::from_secs(30),
            request_timeout: Duration::from_secs(2),
        }
    }
}

impl HealthConfig {
    pub fn with_failure_backoff(mut self, backoff: Duration) -> Self {
        self.failure_backoff = backoff;
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }
}

/// One transport to use at a nameserver's address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TransportConfig {
    pub transport: Transport,

    /// Port override. Defaults to the transport's conventional port.
    #[serde(default)]
    pub port: Option<u16>,
}

impl TransportConfig {
    pub fn new(transport: Transport) -> Self {
        Self {
            transport,
            port: None,
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn udp() -> Self {
        Self::new(Transport::Udp)
    }

    pub fn tcp() -> Self {
        Self::new(Transport::Tcp)
    }

    /// DNS over TLS, verifying the server certificate against `server_name`.
    #[cfg(feature = "tls")]
    pub fn tls(server_name: impl Into<Box<str>>) -> Self {
        Self::new(Transport::Tls {
            auth: TlsAuth::Verify(server_name.into()),
        })
    }

    /// DNS over HTTPS, verifying the server certificate against `server_name`.
    #[cfg(all(feature = "h2", feature = "tls"))]
    pub fn https(server_name: impl Into<Box<str>>, path: impl Into<Box<str>>) -> Self {
        Self::new(Transport::Https {
            auth: TlsAuth::Verify(server_name.into()),
            path: path.into(),
        })
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or_else(|| self.transport.default_port())
    }

    pub fn endpoint(&self, address: IpAddr) -> Endpoint {
        Endpoint::new((address, self.port()).into(), self.transport.clone())
    }
}

/// A nameserver at one IP address, reachable over one or more transports.
#[derive(Debug, Clone, Deserialize)]
pub struct NameserverConfig {
    pub address: IpAddr,
    pub transports: Vec<TransportConfig>,
    #[serde(default)]
    pub policy: TransportPolicy,
    #[serde(default)]
    pub health: HealthConfig,
}

impl NameserverConfig {
    pub fn new(address: IpAddr, transports: Vec<TransportConfig>, policy: TransportPolicy) -> Self {
        Self {
            address,
            transports,
            policy,
            health: HealthConfig::default(),
        }
    }

    pub fn with_health(mut self, health: HealthConfig) -> Self {
        self.health = health;
        self
    }

    pub fn single(address: IpAddr, transport: TransportConfig) -> Self {
        Self::new(address, vec![transport], TransportPolicy::default())
    }

    pub fn endpoints(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.transports.iter().map(|t| t.endpoint(self.address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_is_optional_and_configurable_in_toml() {
        let plain: NameserverConfig = toml_edit::de::from_str(
            r#"address = "1.1.1.1"
transports = [{ transport = "udp" }]"#,
        )
        .unwrap();
        assert_eq!(plain.health, HealthConfig::default());

        let tuned: NameserverConfig = toml_edit::de::from_str(
            r#"address = "1.1.1.1"
transports = [{ transport = "udp" }]
health = { failure_backoff = "5s", request_timeout = "750ms" }"#,
        )
        .unwrap();
        assert_eq!(tuned.health.failure_backoff, Duration::from_secs(5));
        assert_eq!(tuned.health.request_timeout, Duration::from_millis(750));
        assert_eq!(
            HealthConfig::default().request_timeout,
            Duration::from_secs(2)
        );

        let compound: HealthConfig =
            toml_edit::de::from_str(r#"failure_backoff = "1m 30s""#).unwrap();
        assert_eq!(compound.failure_backoff, Duration::from_secs(90));

        let bad = toml_edit::de::from_str::<HealthConfig>(r#"failure_backoff = "soon""#);
        assert!(bad.is_err());
    }
}
