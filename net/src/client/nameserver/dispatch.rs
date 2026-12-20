//! L2: dispatching a request to a set of nameservers.
//!
//! A [`Dispatcher`] takes a message and the addresses of the servers which may
//! answer it, orders them by its [`DispatchStrategy`], and races them
//! (happy eyeballs) until one responds. The nameservers themselves come from a
//! [`NameserverRegistry`], so a stub client (a fixed list of servers) and a
//! recursor (servers discovered per zone) share one code path.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use future_eyeballs::{EyeballConfiguration, EyeballSet, HappyEyeballsError};
use futures::future::BoxFuture;
use serde::Deserialize;
use tower::ServiceExt;
use tracing::Instrument as _;
use walnut_proto::op::Message;

use super::NameserverRegistry;
use crate::client::DnsClientError;

/// A message, and the servers which may answer it.
#[derive(Debug, Clone)]
pub struct ServerRequest {
    pub message: Message,
    pub servers: Vec<IpAddr>,
}

impl ServerRequest {
    pub fn new(message: Message, servers: Vec<IpAddr>) -> Self {
        Self { message, servers }
    }
}

/// Supplies the same servers for every message, adapting a [`Dispatcher`] to a plain
/// `Message` service for stub clients and forwarders.
#[derive(Debug, Clone)]
pub struct FixedServers<S> {
    inner: S,
    servers: Arc<[IpAddr]>,
}

impl<S> FixedServers<S> {
    pub fn new(inner: S, servers: impl Into<Arc<[IpAddr]>>) -> Self {
        Self {
            inner,
            servers: servers.into(),
        }
    }
}

impl<S> tower::Service<Message> for FixedServers<S>
where
    S: tower::Service<ServerRequest>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, message: Message) -> Self::Future {
        self.inner
            .call(ServerRequest::new(message, self.servers.to_vec()))
    }
}

/// Races a request across nameservers.
#[derive(Debug, Clone)]
pub struct Dispatcher {
    inner: Arc<InnerDispatcher>,
}

impl Dispatcher {
    pub fn new(registry: NameserverRegistry, config: DispatchConfig) -> Self {
        Self {
            inner: Arc::new(InnerDispatcher {
                registry,
                config,
                index: AtomicUsize::new(0),
            }),
        }
    }

    pub fn registry(&self) -> &NameserverRegistry {
        &self.inner.registry
    }
}

impl tower::Service<ServerRequest> for Dispatcher {
    type Response = Message;
    type Error = DnsClientError;
    type Future = BoxFuture<'static, Result<Message, DnsClientError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: ServerRequest) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move { inner.send(req).await })
    }
}

/// How servers are ordered before being raced.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Deserialize)]
pub enum DispatchStrategy {
    ConnectionStats,
    RoundRobin,
    UserProvidedOrder,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DispatchConfig {
    pub num_concurrent_requests: usize,
    /// Delay before starting the next server. Written like `"150ms"` in config.
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub attempt_delay: Duration,
    pub strategy: DispatchStrategy,
}

impl Default for DispatchConfig {
    fn default() -> Self {
        Self {
            num_concurrent_requests: 1,
            attempt_delay: Duration::from_millis(150),
            strategy: DispatchStrategy::ConnectionStats,
        }
    }
}

impl DispatchConfig {
    pub fn num_concurrent_requests(&self) -> usize {
        self.num_concurrent_requests.max(1)
    }
}

#[derive(Debug)]
struct InnerDispatcher {
    registry: NameserverRegistry,
    config: DispatchConfig,
    index: AtomicUsize,
}

impl InnerDispatcher {
    async fn send(&self, request: ServerRequest) -> Result<Message, DnsClientError> {
        let mut nameservers = Vec::with_capacity(request.servers.len());
        let mut last_error = None;
        for address in request.servers {
            match self.registry.get(address) {
                Ok(nameserver) => nameservers.push(nameserver),
                Err(error) => {
                    tracing::warn!(dns.address=%address, %error, "skipping nameserver");
                    last_error = Some(error);
                }
            }
        }

        if nameservers.is_empty() {
            return Err(
                last_error.unwrap_or_else(|| DnsClientError::Unavailable("No nameservers".into()))
            );
        }

        match self.config.strategy {
            DispatchStrategy::ConnectionStats => {
                // Servers with no stats at all go last. Stats are read once per
                // server, so the order is consistent while sorting.
                nameservers.sort_by_cached_key(|nameserver| {
                    let stats = nameserver.stats();
                    (stats.is_none(), stats)
                });
            }
            DispatchStrategy::RoundRobin => {
                let first = self.index.fetch_add(1, Ordering::Relaxed) % nameservers.len();
                nameservers.rotate_left(first);
            }
            DispatchStrategy::UserProvidedOrder => {}
        };

        let configuration = EyeballConfiguration {
            concurrent_start_delay: Some(self.config.attempt_delay),
            maximum_concurrency: Some(self.config.num_concurrent_requests()),
            initial_concurrency: Some(self.config.num_concurrent_requests()),
            ..Default::default()
        };

        tracing::trace!(maximum_concurrency=?configuration.maximum_concurrency, "Eyeball Set");

        let mut eyeballs = EyeballSet::new(configuration);

        for nameserver in nameservers {
            let span = tracing::info_span!("nameserver", conn.addr=%nameserver.address());
            eyeballs.push(nameserver.oneshot(request.message.clone()).instrument(span));
        }

        match eyeballs.await {
            Ok(outcome) => Ok(outcome),
            Err(HappyEyeballsError::Error(client_error)) => Err(client_error),
            Err(HappyEyeballsError::NoProgress) => Err(DnsClientError::Closed),
            Err(HappyEyeballsError::Timeout(_)) => Err(DnsClientError::Closed),
            Err(other) => Err(DnsClientError::Unavailable(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn attempt_delay_is_human_readable() {
        let config: DispatchConfig =
            toml_edit::de::from_str("attempt_delay = \"250ms\"\nnum_concurrent_requests = 2")
                .unwrap();
        assert_eq!(config.attempt_delay, Duration::from_millis(250));
        assert_eq!(config.num_concurrent_requests, 2);
    }

    use super::*;
    use crate::client::channel::ChannelManager;
    use crate::client::endpoint::Endpoint;
    use crate::client::nameserver::Nameserver;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;
    use tower::Service;
    use walnut_proto::op::MessageType;

    async fn echo_server() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut message = Message::from_vec(&buf[..n]).unwrap();
                message.metadata.message_type = MessageType::Response;
                socket
                    .send_to(&message.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        addr
    }

    #[tokio::test]
    async fn dispatches_to_servers_named_in_the_request() {
        let server = echo_server().await;
        let channels = ChannelManager::default();

        let registry = NameserverRegistry::new(channels.clone());
        let mut nameserver = Nameserver::empty(server.ip());
        nameserver.push_channel(channels.connect(&Endpoint::udp(server)).unwrap());
        registry.insert(nameserver);

        let mut dispatcher = Dispatcher::new(registry, DispatchConfig::default());
        let mut message = Message::query();
        message.metadata.id = 42;

        let response = dispatcher
            .call(ServerRequest::new(message, vec![server.ip()]))
            .await
            .unwrap();
        assert_eq!(response.metadata.id, 42);
    }

    #[tokio::test]
    async fn fixed_servers_supplies_the_server_list() {
        let server = echo_server().await;
        let channels = ChannelManager::default();

        let registry = NameserverRegistry::new(channels.clone());
        let mut nameserver = Nameserver::empty(server.ip());
        nameserver.push_channel(channels.connect(&Endpoint::udp(server)).unwrap());
        registry.insert(nameserver);

        let dispatcher = Dispatcher::new(registry, DispatchConfig::default());
        let mut stub = FixedServers::new(dispatcher, vec![server.ip()]);

        let mut message = Message::query();
        message.metadata.id = 9;
        assert_eq!(stub.call(message).await.unwrap().metadata.id, 9);
    }

    #[tokio::test]
    async fn no_servers_is_unavailable() {
        let registry = NameserverRegistry::new(ChannelManager::default());
        let mut dispatcher = Dispatcher::new(registry, DispatchConfig::default());

        let error = dispatcher
            .call(ServerRequest::new(Message::query(), vec![]))
            .await
            .unwrap_err();
        assert!(matches!(error, DnsClientError::Unavailable(_)), "{error:?}");

        let error = dispatcher
            .call(ServerRequest::new(
                Message::query(),
                vec!["192.0.2.1".parse().unwrap()],
            ))
            .await
            .unwrap_err();
        assert!(matches!(error, DnsClientError::Unavailable(_)), "{error:?}");
    }
}
