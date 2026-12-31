//! L3: the exchange of one query with a set of servers.
//!
//! Layers at this level act on the *query* rather than the connection: they
//! see the whole [`DnsRequest`] (message, options, original query) along with
//! the zone and servers it is addressed to, and produce a [`DnsResponse`].
//!
//! ```text
//! DnsRequest ─ FixedServers ─▶ ExchangeRequest ─ [layers…] ─ Exchange ─▶ Dispatcher
//! ```
//!
//! A stub client supplies a constant server list with [`FixedServers`]; a
//! recursor builds [`ExchangeRequest`]s itself, naming the zone and servers
//! for each referral. Either way the layers in between are the same.

use std::net::IpAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use walnut_proto::rr::Name;

use super::DnsClientError;
use super::nameserver::{ServerRequest, TransportFilter};
use crate::messages::{DnsRequest, DnsResponse};

/// A request, and where to send it.
#[derive(Debug, Clone)]
pub struct ExchangeRequest {
    pub request: DnsRequest,

    /// The zone the servers are authoritative for. Layers which check that
    /// the answer stays within the zone (bailiwick) use it. `None` for stub
    /// resolvers and forwarders, whose upstream may answer for any name.
    pub zone: Option<Name>,

    /// The servers which may answer.
    pub servers: Vec<IpAddr>,

    /// Which transports may carry the request.
    pub transports: TransportFilter,

    /// When the whole resolution this request belongs to gives up. Layers
    /// which wait (like [`Retry`](super::retry::Retry)) never wait past it.
    pub deadline: Option<std::time::Instant>,
}

impl ExchangeRequest {
    pub fn new(request: DnsRequest, servers: Vec<IpAddr>) -> Self {
        Self {
            request,
            zone: None,
            servers,
            transports: TransportFilter::Any,
            deadline: None,
        }
    }

    pub fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn with_zone(mut self, zone: Name) -> Self {
        self.zone = Some(zone);
        self
    }

    pub fn with_transports(mut self, transports: TransportFilter) -> Self {
        self.transports = transports;
        self
    }
}

/// Addresses every request to the same servers, adapting a stack of
/// [`ExchangeRequest`] layers to a plain [`DnsRequest`] service.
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

impl<S> tower::Service<DnsRequest> for FixedServers<S>
where
    S: tower::Service<ExchangeRequest>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: DnsRequest) -> Self::Future {
        self.inner
            .call(ExchangeRequest::new(request, self.servers.to_vec()))
    }
}

/// The bottom of an exchange stack: sends the message to the servers (L2)
/// and parses the reply.
#[derive(Debug, Clone)]
pub struct Exchange<S> {
    inner: S,
}

impl<S> Exchange<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S> tower::Service<ExchangeRequest> for Exchange<S>
where
    S: tower::Service<ServerRequest, Response = walnut_proto::op::Message, Error = DnsClientError>,
    S::Future: Send + 'static,
{
    type Response = DnsResponse;
    type Error = DnsClientError;
    type Future = BoxFuture<'static, Result<DnsResponse, DnsClientError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: ExchangeRequest) -> Self::Future {
        let (message, _options) = request.request.into_parts();
        let future = self
            .inner
            .call(ServerRequest::new(message, request.servers).with_transports(request.transports));
        Box::pin(async move { Ok(DnsResponse::from_message(future.await?)?) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::channel::ChannelManager;
    use crate::client::endpoint::Endpoint;
    use crate::client::nameserver::{DispatchConfig, Dispatcher, Nameserver, NameserverRegistry};
    use crate::messages::DnsRequestOptions;
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;
    use tower::Service;
    use walnut_proto::op::{Message, MessageType};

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
    async fn fixed_servers_exchange_a_request() {
        let server = echo_server().await;
        let channels = ChannelManager::default();
        let registry = NameserverRegistry::new(channels.clone());
        let mut nameserver = Nameserver::empty(server.ip());
        nameserver.push_channel(channels.connect(&Endpoint::udp(server)).unwrap());
        registry.insert(nameserver);

        let dispatcher = Dispatcher::new(registry, DispatchConfig::default());
        let mut stub = FixedServers::new(Exchange::new(dispatcher), vec![server.ip()]);

        let mut message = Message::query();
        message.metadata.id = 9;
        let response = stub
            .call(DnsRequest::new(message, DnsRequestOptions::default()))
            .await
            .unwrap();
        assert_eq!(response.metadata.id, 9);
    }
}
