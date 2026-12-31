//! L1: a nameserver is one IP address reachable over several transports.
//!
//! A [`Nameserver`] owns one [`Channel`] per configured transport, and the
//! learned state (health, round trip time) of each. It decides which
//! transport serves a request according to its [`TransportPolicy`], falls
//! back to another transport when one fails, and retries a truncated UDP
//! response over a stream transport.

mod config;
mod dispatch;
mod monitor;
mod registry;

use crate::telemetry;
use ::metrics::{counter, histogram};
use std::{
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};

use futures::future::BoxFuture;
use tower::ServiceExt as _;
use tracing::Instrument as _;
use walnut_proto::op::Message;

pub use self::config::{
    HealthConfig, NameserverConfig, TransportConfig, TransportFilter, TransportPolicy,
};
pub use self::dispatch::{DispatchConfig, DispatchStrategy, Dispatcher, ServerRequest};
use self::monitor::MonitoredConnection;
pub use self::monitor::{PriorityTier, StatsSnapshot};
pub use self::registry::{DEFAULT_CAPACITY, NameserverProfile, NameserverRegistry};

use super::DnsClientError;
use super::channel::{Channel, ChannelManager};

type Slot = MonitoredConnection<Channel>;

#[derive(Debug, Clone)]
pub struct Nameserver {
    slots: Vec<Slot>,
    address: IpAddr,
    policy: TransportPolicy,
    health: HealthConfig,
}

impl Nameserver {
    pub fn empty(address: IpAddr) -> Self {
        Self::with_policy(address, TransportPolicy::default())
    }

    pub fn with_policy(address: IpAddr, policy: TransportPolicy) -> Self {
        Self {
            slots: Vec::new(),
            address,
            policy,
            health: HealthConfig::default(),
        }
    }

    pub fn with_health(mut self, health: HealthConfig) -> Self {
        self.health = health;
        self
    }

    /// Build a nameserver, creating a channel for each configured transport.
    pub fn new(
        configuration: &NameserverConfig,
        channels: &ChannelManager,
    ) -> Result<Self, DnsClientError> {
        let mut nameserver = Self::with_policy(configuration.address, configuration.policy)
            .with_health(configuration.health);
        for endpoint in configuration.endpoints() {
            nameserver.push_channel(channels.connect(&endpoint)?);
        }
        Ok(nameserver)
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn policy(&self) -> TransportPolicy {
        self.policy
    }

    /// The stats of this nameserver's best channel, right now.
    pub fn stats(&self) -> Option<StatsSnapshot> {
        self.slots
            .iter()
            .map(|slot| slot.monitor().snapshot())
            .min()
    }

    pub fn push_channel(&mut self, channel: Channel) {
        self.slots.push(MonitoredConnection::new(
            &channel.protocol(),
            channel,
            &self.health,
        ));
    }

    /// The channels this nameserver will try, in order, under its policy and
    /// the request's `filter`.
    fn candidates(&self, filter: TransportFilter) -> Vec<&Slot> {
        let mut candidates: Vec<&Slot> = self
            .slots
            .iter()
            .filter(|slot| {
                let transport = &slot.inner().endpoint().transport;
                self.policy.allows(transport) && filter.allows(transport)
            })
            .collect();

        // Failing transports go last, then the policy's preference, then the
        // measured health (connected, then least busy, then fastest). Stats
        // are read once per channel, so the order is consistent. The sort is
        // stable, so configuration order breaks any remaining ties.
        candidates.sort_by_cached_key(|slot| {
            let stats = slot.monitor().snapshot();
            (
                stats.priority() == PriorityTier::Failing,
                self.policy.class(&slot.inner().endpoint().transport),
                stats,
            )
        });
        candidates
    }
}

/// A message for one nameserver, and which of its transports may carry it.
#[derive(Debug, Clone)]
pub struct NameserverRequest {
    pub message: Message,
    pub transports: TransportFilter,
}

impl NameserverRequest {
    pub fn new(message: Message, transports: TransportFilter) -> Self {
        Self {
            message,
            transports,
        }
    }
}

impl From<Message> for NameserverRequest {
    fn from(message: Message) -> Self {
        Self::new(message, TransportFilter::Any)
    }
}

impl tower::Service<Message> for Nameserver {
    type Response = Message;

    type Error = DnsClientError;

    type Future = NameserverFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        tower::Service::<NameserverRequest>::poll_ready(self, cx)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        tower::Service::<NameserverRequest>::call(self, req.into())
    }
}

impl tower::Service<NameserverRequest> for Nameserver {
    type Response = Message;

    type Error = DnsClientError;

    type Future = NameserverFuture;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: NameserverRequest) -> Self::Future {
        let NameserverRequest {
            message: req,
            transports,
        } = request;
        let addr = self.address();
        let request_timeout = self.health.request_timeout;
        let candidates: Vec<Slot> = self.candidates(transports).into_iter().cloned().collect();

        NameserverFuture(Box::pin(async move {
            // A truncated UDP answer, held in case no stream transport can improve on it.
            let mut truncated = None;
            let mut last_error = None;

            for slot in candidates {
                let protocol = *slot.protocol();
                if truncated.is_some() && protocol == crate::messages::Protocol::Udp {
                    continue;
                }

                let span =
                    tracing::debug_span!("dns_request", dns.address=%addr, dns.protocol=%protocol);
                let monitor = slot.monitor().clone();
                let started = std::time::Instant::now();
                let attempt = slot.oneshot(req.clone()).instrument(span);
                // A timeout cancels the request, which records nothing by
                // itself, so the failure is recorded here.
                let result = match tokio::time::timeout(request_timeout, attempt).await {
                    Ok(result) => result,
                    Err(_) => {
                        monitor.fail();
                        Err(DnsClientError::Timeout)
                    }
                };

                let outcome = match &result {
                    Ok(response)
                        if response.metadata.truncation
                            && protocol == crate::messages::Protocol::Udp =>
                    {
                        "truncated"
                    }
                    Ok(_) => "ok",
                    Err(DnsClientError::Timeout) => "timeout",
                    Err(_) => "error",
                };
                let transport = telemetry::transport(protocol);
                counter!(telemetry::NAMESERVER_ATTEMPTS, "transport" => transport, "outcome" => outcome)
                    .increment(1);
                histogram!(telemetry::NAMESERVER_ATTEMPT_SECONDS, "transport" => transport, "outcome" => outcome)
                    .record(started.elapsed().as_secs_f64());

                match result {
                    Ok(response)
                        if response.metadata.truncation
                            && protocol == crate::messages::Protocol::Udp =>
                    {
                        tracing::debug!(dns.address=%addr, "truncated UDP response, retrying with a stream transport");
                        truncated = Some(response);
                    }
                    Ok(response) => {
                        tracing::debug!(dns.address=%addr, dns.protocol=%protocol, "dns response received");
                        return Ok(response);
                    }
                    Err(error) if error.is_transport_failure() => {
                        // Dead and slow authoritative servers are routine for a recursor;
                        // the metrics count them, so this is only for debugging.
                        tracing::debug!(dns.address=%addr, dns.protocol=%protocol, %error, "dns transport failed");
                        last_error = Some(error);
                    }
                    Err(error) => return Err(error),
                }
            }

            if let Some(response) = truncated {
                return Ok(response);
            }

            Err(last_error.unwrap_or_else(|| {
                DnsClientError::Unavailable(format!(
                    "No transports available for nameserver {addr}"
                ))
            }))
        }))
    }
}

pub struct NameserverFuture(BoxFuture<'static, Result<Message, DnsClientError>>);

impl Future for NameserverFuture {
    type Output = Result<Message, DnsClientError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::endpoint::Endpoint;
    use crate::messages::Protocol;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn addr() -> SocketAddr {
        "127.0.0.1:53".parse().unwrap()
    }

    fn nameserver(policy: TransportPolicy, endpoints: Vec<Endpoint>) -> Nameserver {
        let channels = ChannelManager::default();
        let mut ns = Nameserver::with_policy(addr().ip(), policy);
        for endpoint in endpoints {
            ns.push_channel(channels.connect(&endpoint).unwrap());
        }
        ns
    }

    fn order(ns: &Nameserver) -> Vec<Protocol> {
        ns.candidates(TransportFilter::Any)
            .iter()
            .map(|s| *s.protocol())
            .collect()
    }

    #[tokio::test]
    async fn plain_first_prefers_udp_then_tcp() {
        let ns = nameserver(
            TransportPolicy::PlainFirst,
            vec![Endpoint::tcp(addr()), Endpoint::udp(addr())],
        );
        assert_eq!(order(&ns), [Protocol::Udp, Protocol::Tcp]);
    }

    #[tokio::test]
    async fn stream_filter_excludes_udp_for_one_request() {
        let ns = nameserver(
            TransportPolicy::PlainFirst,
            vec![Endpoint::udp(addr()), Endpoint::tcp(addr())],
        );
        let streams: Vec<_> = ns
            .candidates(TransportFilter::StreamOnly)
            .iter()
            .map(|s| *s.protocol())
            .collect();
        assert_eq!(streams, [Protocol::Tcp]);
        assert_eq!(order(&ns), [Protocol::Udp, Protocol::Tcp]);

        let mut udp_only = nameserver(TransportPolicy::PlainFirst, vec![Endpoint::udp(addr())]);
        let request = NameserverRequest::new(Message::query(), TransportFilter::StreamOnly);
        let error = tower::Service::call(&mut udp_only, request)
            .await
            .unwrap_err();
        assert!(matches!(error, DnsClientError::Unavailable(_)), "{error:?}");
    }

    #[tokio::test]
    async fn stream_only_excludes_udp() {
        let ns = nameserver(
            TransportPolicy::StreamOnly,
            vec![Endpoint::udp(addr()), Endpoint::tcp(addr())],
        );
        assert_eq!(order(&ns), [Protocol::Tcp]);
    }

    #[tokio::test]
    async fn failing_transport_goes_last() {
        let ns = nameserver(
            TransportPolicy::PlainFirst,
            vec![Endpoint::udp(addr()), Endpoint::tcp(addr())],
        );
        ns.slots[0].monitor().fail();
        assert_eq!(order(&ns), [Protocol::Tcp, Protocol::Udp]);
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn encrypted_policies() {
        use crate::client::endpoint::TlsAuth;
        let tls = || Endpoint::tls(addr(), TlsAuth::Opportunistic);

        let first = nameserver(
            TransportPolicy::EncryptedFirst,
            vec![Endpoint::udp(addr()), tls()],
        );
        assert_eq!(order(&first), [Protocol::Tls, Protocol::Udp]);

        let only = nameserver(
            TransportPolicy::EncryptedOnly,
            vec![Endpoint::udp(addr()), tls()],
        );
        assert_eq!(order(&only), [Protocol::Tls]);
    }

    #[tokio::test]
    async fn no_allowed_transport_is_unavailable() {
        use tower::Service;
        let mut ns = nameserver(TransportPolicy::StreamOnly, vec![Endpoint::udp(addr())]);
        let error = ns.call(Message::query()).await.unwrap_err();
        assert!(matches!(error, DnsClientError::Unavailable(_)), "{error:?}");
    }

    /// A transport which never answers times out, is demoted, and the next one is used.
    #[tokio::test]
    async fn timeout_falls_back_and_demotes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};
        use tower::Service;
        use walnut_proto::op::MessageType;

        let (udp, tcp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)).await {
                break (udp, tcp);
            }
        };
        let server: SocketAddr = tcp.local_addr().unwrap();

        // UDP: bound, but never answers. Keep the socket alive.
        let _blackhole = udp;

        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                    stream.read_exact(&mut buf).await.unwrap();
                    let mut message = Message::from_vec(&buf).unwrap();
                    message.metadata.message_type = MessageType::Response;
                    let bytes = message.to_vec().unwrap();
                    stream
                        .write_all(&(bytes.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    stream.write_all(&bytes).await.unwrap();
                });
            }
        });

        let health = HealthConfig::default().with_request_timeout(Duration::from_millis(100));
        let channels = ChannelManager::default();
        let mut ns =
            Nameserver::with_policy(server.ip(), TransportPolicy::PlainFirst).with_health(health);
        for endpoint in [Endpoint::udp(server), Endpoint::tcp(server)] {
            ns.push_channel(channels.connect(&endpoint).unwrap());
        }

        let started = std::time::Instant::now();
        let mut request = Message::query();
        request.metadata.id = 11;
        let (response, metrics) = crate::telemetry::capture::record(ns.call(request)).await;
        let response = response.unwrap();
        assert_eq!(response.metadata.id, 11);
        assert!(started.elapsed() < Duration::from_secs(2));

        // One timed-out UDP try, then a TCP try which worked.
        let attempts = |transport, outcome| {
            metrics.counter(
                crate::telemetry::NAMESERVER_ATTEMPTS,
                &[("transport", transport), ("outcome", outcome)],
            )
        };
        assert_eq!(attempts("udp", "timeout"), 1);
        assert_eq!(attempts("tcp", "ok"), 1);
        let tcp_times = metrics.histogram(
            crate::telemetry::NAMESERVER_ATTEMPT_SECONDS,
            &[("transport", "tcp"), ("outcome", "ok")],
        );
        assert_eq!(tcp_times.len(), 1);
        let udp_times = metrics.histogram(
            crate::telemetry::NAMESERVER_ATTEMPT_SECONDS,
            &[("transport", "udp"), ("outcome", "timeout")],
        );
        // The timeout is the configured 100ms, not instant.
        assert!(udp_times[0] >= 0.09, "{udp_times:?}");

        // The silent UDP transport is now behind TCP.
        assert_eq!(order(&ns), [Protocol::Tcp, Protocol::Udp]);
    }

    /// A truncated UDP answer is retried over TCP.
    #[tokio::test]
    async fn truncated_udp_falls_back_to_tcp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};
        use tower::Service;
        use walnut_proto::op::MessageType;

        // Both sockets must share a port number, as the nameserver has one IP.
        let (udp, tcp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)).await {
                break (udp, tcp);
            }
        };
        let server: SocketAddr = tcp.local_addr().unwrap();

        // UDP: answer everything with TC set and no answers.
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                let mut message = Message::from_vec(&buf[..n]).unwrap();
                message.metadata.message_type = MessageType::Response;
                message.metadata.truncation = true;
                udp.send_to(&message.to_vec().unwrap(), peer).await.unwrap();
            }
        });

        // TCP: answer with an authoritative flag so we can tell the responses apart.
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                tokio::spawn(async move {
                    loop {
                        let mut len = [0u8; 2];
                        if stream.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                        stream.read_exact(&mut buf).await.unwrap();
                        let mut message = Message::from_vec(&buf).unwrap();
                        message.metadata.message_type = MessageType::Response;
                        message.metadata.authoritative = true;
                        let bytes = message.to_vec().unwrap();
                        stream
                            .write_all(&(bytes.len() as u16).to_be_bytes())
                            .await
                            .unwrap();
                        stream.write_all(&bytes).await.unwrap();
                    }
                });
            }
        });

        let mut ns = nameserver(
            TransportPolicy::PlainFirst,
            vec![Endpoint::udp(server), Endpoint::tcp(server)],
        );
        let mut request = Message::query();
        request.metadata.id = 7;
        let response = ns.call(request).await.unwrap();
        assert!(!response.metadata.truncation);
        assert!(response.metadata.authoritative);
    }
}
