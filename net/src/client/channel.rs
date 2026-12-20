//! L0: a channel is a connection (pool) to exactly one [`Endpoint`].
//!
//! A channel knows how to move one `Message` to an endpoint and bring the
//! response back. It has no policy: no retries, no fallback between
//! transports, no server selection, no statistics. Those belong to the layers above.

use std::future::{Ready, ready};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll};
use std::time::Duration;

use chateau::client::ConnectionManagerService;
use chateau::client::conn::dns::{SocketAddrs, StaticResolver};
use chateau::client::conn::protocol::framed::FramedProtocol;
use chateau::client::conn::service::ClientExecutorService;
use chateau::client::conn::transport::tcp::{SimpleTcpTransport, TcpTransportConfig};
use chateau::client::pool::manager::ConnectionManagerConfig;
use chateau::services::SharedService;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tower::Service;
use walnut_proto::op::Message;

use super::DnsClientError;
use super::endpoint::{Endpoint, Transport};
use super::udp::{DnsUdpProtocol, DnsUdpTransport};
use crate::codec::DnsCodec;
use crate::messages::Protocol;

#[cfg(feature = "tls")]
use super::endpoint::TlsAuth;
#[cfg(feature = "tls")]
use std::sync::Arc;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct BindSettings {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl BindSettings {
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

impl From<Option<IpAddr>> for BindSettings {
    fn from(addr: Option<IpAddr>) -> Self {
        match addr {
            Some(IpAddr::V4(v4)) => Self {
                v4: Some(v4),
                v6: None,
            },
            Some(IpAddr::V6(v6)) => Self {
                v4: None,
                v6: Some(v6),
            },
            None => Self::default(),
        }
    }
}

/// Connection settings which apply across channels.
#[derive(Debug, Clone)]
pub struct ChannelSettings {
    /// Local address to bind outbound sockets to. Ignored for an endpoint of
    /// the other address family.
    pub bind: BindSettings,

    /// Base TLS configuration (trust roots, protocol versions). ALPN and, for
    /// opportunistic channels, the certificate verifier are set per channel.
    #[cfg(feature = "tls")]
    pub tls: Arc<rustls::ClientConfig>,

    /// Timeout for establishing a stream connection.
    pub connect_timeout: Option<Duration>,

    /// How long an idle stream connection is kept open.
    pub idle_timeout: Option<Duration>,
}

impl Default for ChannelSettings {
    fn default() -> Self {
        Self {
            bind: Default::default(),
            #[cfg(feature = "tls")]
            tls: Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore {
                        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                    })
                    .with_no_client_auth(),
            ),
            connect_timeout: Some(Duration::from_secs(2)),
            idle_timeout: Some(Duration::from_secs(60)),
        }
    }
}

impl ChannelSettings {
    /// Sets the bind address for the channel.
    pub fn with_bind_address(self, addr: Option<IpAddr>) -> Self {
        match addr {
            Some(IpAddr::V4(v4)) => self.with_bind_v4(Some(v4)),
            Some(IpAddr::V6(v6)) => self.with_bind_v6(Some(v6)),
            None => self,
        }
    }

    /// Sets the bind address for the channel on IPv4.
    pub fn with_bind_v4(mut self, v4: Option<Ipv4Addr>) -> Self {
        self.bind.v4 = v4;
        self
    }

    /// Sets the bind address for the channel on IPv6.
    pub fn with_bind_v6(mut self, v6: Option<Ipv6Addr>) -> Self {
        self.bind.v6 = v6;
        self
    }

    /// Sets the bind address for the channel on both IPv4 and IPv6.
    pub fn with_bind(mut self, bind: BindSettings) -> Self {
        self.bind = bind;
        self
    }

    #[cfg(feature = "tls")]
    /// Sets the TLS configuration for the channel.
    pub fn with_tls(mut self, tls: Arc<rustls::ClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    /// Sets the connect timeout for the channel.
    pub fn with_connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets the idle timeout for the channel.
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Local address to bind for a connection to `remote`, honoring the
    /// address family of the remote.
    fn bind_for(&self, remote: IpAddr) -> IpAddr {
        match remote {
            IpAddr::V4(_) => self.bind.v4.unwrap_or(Ipv4Addr::UNSPECIFIED).into(),
            IpAddr::V6(_) => self.bind.v6.unwrap_or(Ipv6Addr::UNSPECIFIED).into(),
        }
    }

    /// Get the TCP Connection Config for the channel.
    fn tcp_config(&self, remote: IpAddr) -> TcpTransportConfig {
        let mut config = TcpTransportConfig::default();
        config.connect_timeout = self.connect_timeout;
        match self.bind_for(remote) {
            IpAddr::V4(addr) if !addr.is_unspecified() => config.local_address_ipv4 = Some(addr),
            IpAddr::V6(addr) if !addr.is_unspecified() => config.local_address_ipv6 = Some(addr),
            _ => {}
        }
        config
    }

    /// Get the connection manager config for stream-based connections.
    fn stream_manager_config(&self) -> ConnectionManagerConfig {
        let mut config = ConnectionManagerConfig::default();
        config.idle_timeout = self.idle_timeout;
        config.max_idle_per_host = 1;
        config.continue_after_preemption = true;
        config
    }

    /// Get the connection manager config for UDP-based connections.
    fn udp_manager_config(&self) -> ConnectionManagerConfig {
        // The socket is connectionless: keep it for the life of the channel.
        let mut config = ConnectionManagerConfig::default();
        config.idle_timeout = None;
        config.max_idle_per_host = 1;
        config.continue_after_preemption = false;
        config
    }

    #[cfg(feature = "tls")]
    /// Get the TLS configuration for the channel.
    fn tls_config(&self, auth: &TlsAuth, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
        let mut config = (*self.tls).clone();
        config.alpn_protocols = vec![alpn.to_vec()];
        if let TlsAuth::Opportunistic = auth {
            let schemes = config
                .crypto_provider()
                .signature_verification_algorithms
                .supported_schemes();
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(opportunistic::AcceptAny { schemes }));
        }
        Arc::new(config)
    }
}

/// The name to present for TLS. Opportunistic channels have no name to verify,
/// so the IP address is used (which rustls never sends as SNI).
#[cfg(feature = "tls")]
fn tls_host(auth: &TlsAuth, addr: SocketAddr) -> Box<str> {
    match auth {
        TlsAuth::Verify(name) => name.clone(),
        TlsAuth::Opportunistic => addr.ip().to_string().into(),
    }
}

#[cfg(feature = "tls")]
mod opportunistic {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    /// Certificate "verification" for opportunistic encryption (RFC 7858 §4.1):
    /// protects against passive observers only, never against an active attacker.
    #[derive(Debug)]
    pub(super) struct AcceptAny {
        pub(super) schemes: Vec<SignatureScheme>,
    }

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.schemes.clone()
        }
    }
}

/// A connection (pool) to a single endpoint, speaking one transport.
#[derive(Debug, Clone)]
pub struct Channel {
    service: SharedService<Message, Message, DnsClientError>,
    endpoint: Endpoint,
}

impl Channel {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn protocol(&self) -> Protocol {
        self.endpoint.protocol()
    }

    pub fn address(&self) -> SocketAddr {
        self.endpoint.addr
    }
}

impl Service<Message> for Channel {
    type Response = Message;
    type Error = DnsClientError;
    type Future = BoxFuture<'static, Result<Message, DnsClientError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        self.service.call(req)
    }
}

/// Builds [`Channel`]s from [`Endpoint`]s. Building is cheap and lazy: no
/// socket is opened until the first request.
#[derive(Debug, Clone, Default)]
pub struct ChannelManager {
    settings: ChannelSettings,
}

impl ChannelManager {
    pub fn new(settings: ChannelSettings) -> Self {
        Self { settings }
    }

    pub fn settings(&self) -> &ChannelSettings {
        &self.settings
    }

    /// Build a channel for `endpoint`.
    pub fn connect(&self, endpoint: &Endpoint) -> Result<Channel, DnsClientError> {
        let service = match &endpoint.transport {
            Transport::Udp => self.udp(endpoint.addr),
            Transport::Tcp => self.tcp(endpoint.addr),
            #[cfg(feature = "tls")]
            Transport::Tls { auth } => self.tls(endpoint.addr, auth),
            #[cfg(all(feature = "h2", feature = "tls"))]
            Transport::Https { auth, path } => self.https(endpoint.addr, auth, path)?,
        };
        Ok(Channel {
            service,
            endpoint: endpoint.clone(),
        })
    }

    fn udp(&self, addr: SocketAddr) -> SharedService<Message, Message, DnsClientError> {
        let bind = SocketAddr::new(self.settings.bind_for(addr.ip()), 0);
        let codec: DnsCodec<Message, Message> = DnsCodec::new_for_protocol(Protocol::Udp);

        let svc = tower::ServiceBuilder::new()
            .map_err(DnsClientError::from)
            .service(ConnectionManagerService::new(
                DnsUdpTransport::new(bind, addr),
                DnsUdpProtocol::new(codec, false),
                ClientExecutorService::new(),
                self.settings.udp_manager_config(),
            ));
        SharedService::new(svc)
    }

    fn tcp(&self, addr: SocketAddr) -> SharedService<Message, Message, DnsClientError> {
        let codec: DnsCodec<Message, Message> = DnsCodec::new_for_protocol(Protocol::Tcp);

        let svc = tower::ServiceBuilder::new()
            .map_err(DnsClientError::from)
            .service(ConnectionManagerService::new(
                SimpleTcpTransport::new(
                    StaticResolver::new(SocketAddrs::from(addr)),
                    self.settings.tcp_config(addr.ip()),
                ),
                FramedProtocol::new(codec),
                ClientExecutorService::new(),
                self.settings.stream_manager_config(),
            ));
        SharedService::new(svc)
    }

    #[cfg(feature = "tls")]
    fn tls(
        &self,
        addr: SocketAddr,
        auth: &TlsAuth,
    ) -> SharedService<Message, Message, DnsClientError> {
        use chateau::client::conn::transport::StaticHostTlsTransport;

        let codec: DnsCodec<Message, Message> = DnsCodec::new_for_protocol(Protocol::Tls);
        let transport = StaticHostTlsTransport::new(
            SimpleTcpTransport::new(
                StaticResolver::new(SocketAddrs::from(addr)),
                self.settings.tcp_config(addr.ip()),
            ),
            self.settings.tls_config(auth, b"dot"),
            tls_host(auth, addr),
        );

        let svc = tower::ServiceBuilder::new()
            .map_err(DnsClientError::from)
            .service(ConnectionManagerService::new(
                transport,
                FramedProtocol::new(codec),
                ClientExecutorService::new(),
                self.settings.stream_manager_config(),
            ));
        SharedService::new(svc)
    }

    #[cfg(all(feature = "h2", feature = "tls"))]
    fn https(
        &self,
        addr: SocketAddr,
        auth: &TlsAuth,
        path: &str,
    ) -> Result<SharedService<Message, Message, DnsClientError>, DnsClientError> {
        use chateau::client::conn::transport::StaticHostTlsTransport;
        use hyperdriver::bridge::rt::TokioExecutor;
        use hyperdriver::client::conn::transport::tcp::SimpleTcpTransport;

        use super::DnsOverHttpLayer;

        // The authority is the Host the server routes on, so it is the name we verify it by.
        // (An opportunistic connection has no name: a placeholder is all there is.)
        let authority = match auth {
            TlsAuth::Verify(name) => &**name,
            TlsAuth::Opportunistic => "dns",
        };
        let uri = format!("https://{authority}/{}", path.trim_start_matches('/'))
            .parse()
            .map_err(|error: http::uri::InvalidUri| DnsClientError::Protocol(error.into()))?;

        let transport = StaticHostTlsTransport::new(
            SimpleTcpTransport::new(
                StaticResolver::new(SocketAddrs::from(addr)),
                self.settings.tcp_config(addr.ip()),
            ),
            self.settings.tls_config(auth, b"h2"),
            tls_host(auth, addr),
        );

        let svc = tower::ServiceBuilder::new()
            .layer(DnsOverHttpLayer::new(http::Version::HTTP_2, uri))
            .service(ConnectionManagerService::new(
                transport,
                hyperdriver::client::conn::protocol::Http2Builder::new(TokioExecutor),
                ClientExecutorService::new(),
                self.settings.stream_manager_config(),
            ));
        Ok(SharedService::new(svc))
    }
}

impl Service<Endpoint> for ChannelManager {
    type Response = Channel;
    type Error = DnsClientError;
    type Future = Ready<Result<Channel, DnsClientError>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, endpoint: Endpoint) -> Self::Future {
        ready(self.connect(&endpoint))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_matches_address_family() {
        let settings = ChannelSettings::default().with_bind_v4(Some(Ipv4Addr::LOCALHOST.into()));
        assert_eq!(
            settings.bind_for(Ipv4Addr::new(1, 1, 1, 1).into()),
            IpAddr::from(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            settings.bind_for(Ipv6Addr::LOCALHOST.into()),
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        );
    }

    #[tokio::test]
    async fn builds_plain_channels_lazily() {
        let manager = ChannelManager::default();
        let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();

        for endpoint in [Endpoint::udp(addr), Endpoint::tcp(addr)] {
            let channel = manager.connect(&endpoint).unwrap();
            assert_eq!(channel.endpoint(), &endpoint);
            assert_eq!(channel.protocol(), endpoint.protocol());
        }
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn builds_opportunistic_tls() {
        let manager = ChannelManager::default();
        let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
        let channel = manager
            .connect(&Endpoint::tls(addr, TlsAuth::Opportunistic))
            .unwrap();
        assert_eq!(channel.protocol(), Protocol::Tls);
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;
    use tokio::net::UdpSocket;
    use walnut_proto::op::MessageType;

    /// A response from some other address than the one we asked is refused,
    /// even if it carries the right ID.
    #[tokio::test]
    async fn udp_response_from_another_address_is_refused() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let impostor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let mut message = Message::from_vec(&buf[..n]).unwrap();
            message.metadata.message_type = MessageType::Response;
            impostor
                .send_to(&message.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let mut channel = ChannelManager::default()
            .connect(&Endpoint::udp(addr))
            .unwrap();
        let mut request = Message::query();
        request.metadata.id = 5;
        let error = tokio::time::timeout(Duration::from_secs(2), channel.call(request))
            .await
            .expect("an answer arrived")
            .unwrap_err();
        assert!(
            matches!(error, DnsClientError::InvalidResponse(_)),
            "{error:?}"
        );
    }
}
