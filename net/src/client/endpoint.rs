use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::messages::Protocol;

/// DNS Transport Protocol
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// UDP transport
    Udp,

    /// TCP transport
    Tcp,

    /// DNS over TLS (RFC 7858)
    #[cfg(feature = "tls")]
    Tls { auth: TlsAuth },

    /// DNS over HTTPS (RFC 8484)
    #[cfg(all(feature = "h2", feature = "tls"))]
    Https { auth: TlsAuth, path: Box<str> },
}

impl Transport {
    /// The wire protocol this transport speaks.
    pub fn protocol(&self) -> Protocol {
        match self {
            Transport::Udp => Protocol::Udp,
            Transport::Tcp => Protocol::Tcp,
            #[cfg(feature = "tls")]
            Transport::Tls { .. } => Protocol::Tls,
            #[cfg(all(feature = "h2", feature = "tls"))]
            Transport::Https { .. } => Protocol::Https,
        }
    }

    /// Is this transport encrypted? (Opportunistic TLS counts: it resists passive observers.)
    pub fn is_encrypted(&self) -> bool {
        match self {
            Transport::Udp | Transport::Tcp => false,
            #[cfg(feature = "tls")]
            Transport::Tls { .. } => true,
            #[cfg(all(feature = "h2", feature = "tls"))]
            Transport::Https { .. } => true,
        }
    }

    /// Is the peer's identity verified?
    pub fn is_authenticated(&self) -> bool {
        match self {
            Transport::Udp | Transport::Tcp => false,
            #[cfg(feature = "tls")]
            Transport::Tls { auth } => auth.is_verified(),
            #[cfg(all(feature = "h2", feature = "tls"))]
            Transport::Https { auth, .. } => auth.is_verified(),
        }
    }

    /// The conventional port for this transport.
    pub fn default_port(&self) -> u16 {
        match self {
            Transport::Udp | Transport::Tcp => 53,
            #[cfg(feature = "tls")]
            Transport::Tls { .. } => 853,
            #[cfg(all(feature = "h2", feature = "tls"))]
            Transport::Https { .. } => 443,
        }
    }
}

/// TLS Authentication Strategy
#[cfg(feature = "tls")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsAuth {
    /// SNI + certificate validation, against the given server name.
    Verify(Box<str>),
    /// Encrypt, don't authenticate (RFC 7858 §4.1).
    Opportunistic,
}

#[cfg(feature = "tls")]
impl TlsAuth {
    pub fn is_verified(&self) -> bool {
        matches!(self, TlsAuth::Verify(_))
    }
}

/// A single way of reaching a nameserver: an address and the transport to use there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub transport: Transport,
}

impl Endpoint {
    pub fn new(addr: SocketAddr, transport: Transport) -> Self {
        Self { addr, transport }
    }

    pub fn udp(addr: SocketAddr) -> Self {
        Self::new(addr, Transport::Udp)
    }

    pub fn tcp(addr: SocketAddr) -> Self {
        Self::new(addr, Transport::Tcp)
    }

    #[cfg(feature = "tls")]
    pub fn tls(addr: SocketAddr, auth: TlsAuth) -> Self {
        Self::new(addr, Transport::Tls { auth })
    }

    #[cfg(all(feature = "h2", feature = "tls"))]
    pub fn https(addr: SocketAddr, auth: TlsAuth, path: impl Into<Box<str>>) -> Self {
        Self::new(
            addr,
            Transport::Https {
                auth,
                path: path.into(),
            },
        )
    }

    pub fn protocol(&self) -> Protocol {
        self.transport.protocol()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.protocol(), self.addr)
    }
}
