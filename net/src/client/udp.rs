use crate::telemetry;
use ::metrics::counter;
use std::future::Ready;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use chateau::client::ConnectionManagerService;
use chateau::client::conn::Connection;
use chateau::client::conn::protocol::Multiplexed;
use chateau::client::conn::protocol::framed::{FramedConnection, ResponseFuture};
use chateau::client::conn::service::ClientExecutorService;
use chateau::client::pool::manager::ConnectionManagerConfig;
use chateau::client::pool::{PoolableConnection, PoolableStream};
use chateau::info::HasConnectionInfo;
use chateau::services::SharedService;
use futures::future::BoxFuture;
use serde::Deserialize;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio_util::udp::UdpFramed;

use crate::codec::DnsCodec;
use crate::messages::Protocol;
use walnut_proto::op::Message;

use super::DnsClientError;

#[derive(Clone)]
enum Bind {
    Address(SocketAddr),
    Socket(Arc<UdpSocket>),
}

#[derive(Clone)]
pub struct DnsUdpTransport {
    bind: Arc<Mutex<Bind>>,
    address: SocketAddr,
}

impl DnsUdpTransport {
    /// Create a new UDP transport for connection to a specific address
    pub fn new(bind: SocketAddr, address: SocketAddr) -> Self {
        Self {
            bind: Arc::new(Mutex::new(Bind::Address(bind))),
            address,
        }
    }

    /// Share this UDP connection with another address
    pub fn share(&self, address: SocketAddr) -> Self {
        Self {
            bind: self.bind.clone(),
            address,
        }
    }
}

impl tower::Service<&Message> for DnsUdpTransport {
    type Response = DnsUdpAddressed;

    type Error = io::Error;

    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: &Message) -> Self::Future {
        let bind = self.bind.clone();
        let addr = self.address;
        Box::pin(async move {
            let mut inner = bind.lock().await;
            let socket = match &*inner {
                Bind::Address(socket_addr) => {
                    let udp_socket = Arc::new(UdpSocket::bind(*socket_addr).await?);
                    *inner = Bind::Socket(udp_socket.clone());
                    udp_socket
                }
                Bind::Socket(udp_socket) => udp_socket.clone(),
            };
            Ok(DnsUdpAddressed {
                socket,
                destination: addr,
            })
        })
    }
}

#[derive(Debug, Clone)]
pub struct DnsUdpAddressed {
    socket: Arc<UdpSocket>,
    destination: SocketAddr,
}

impl HasConnectionInfo for DnsUdpAddressed {
    type Addr = SocketAddr;

    fn info(&self) -> chateau::info::ConnectionInfo<Self::Addr> {
        chateau::info::ConnectionInfo {
            local_addr: self.socket.local_addr().unwrap(),
            remote_addr: self.destination,
        }
    }
}

impl PoolableStream for DnsUdpAddressed {
    fn can_share(&self) -> bool {
        //udp can always be shared
        true
    }
}

#[derive(Clone)]
pub struct DnsUdpProtocol {
    codec: DnsCodec<Message, Message>,
    spawn: bool,
}

impl DnsUdpProtocol {
    pub fn new(codec: DnsCodec<Message, Message>, spawn: bool) -> Self {
        Self { codec, spawn }
    }
}

impl tower::Service<DnsUdpAddressed> for DnsUdpProtocol {
    type Response = DnsUdpConnection;

    type Error = std::io::Error;

    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: DnsUdpAddressed) -> Self::Future {
        let connection = FramedConnection::new(UdpFramed::new(req.socket, self.codec.clone()));
        if self.spawn {
            let driver = connection.driver();
            tokio::task::spawn(driver.into_future());
        }
        std::future::ready(Ok(DnsUdpConnection {
            connection,
            destination: req.destination,
        }))
    }
}

impl<IO> Multiplexed<IO> for DnsUdpProtocol {
    fn multiplex(&self) -> bool {
        true
    }

    fn multiplex_ready(&self, _: &IO) -> bool {
        true
    }
}

type FramedDnsConnection = FramedConnection<
    UdpFramed<DnsCodec<Message, Message>, Arc<UdpSocket>>,
    (Message, SocketAddr),
    (Message, SocketAddr),
>;

#[derive(Debug, Clone)]
pub struct DnsUdpConnection {
    connection: FramedDnsConnection,
    destination: SocketAddr,
}

impl tower::Service<Message> for DnsUdpConnection {
    type Response = Message;

    type Error = DnsClientError;

    type Future = DnsUdpConnectionFuture;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        tower::Service::poll_ready(&mut self.connection, cx)
            .map_err(|error| DnsClientError::Protocol(error.into()))
    }

    fn call(&mut self, req: Message) -> Self::Future {
        DnsUdpConnectionFuture::new(
            self.connection.send((req, self.destination)),
            self.destination,
        )
    }
}

impl Connection<Message> for DnsUdpConnection {
    type Response = Message;

    type Error = DnsClientError;

    type Future = DnsUdpConnectionFuture;

    fn send_request(&mut self, request: Message) -> Self::Future {
        DnsUdpConnectionFuture::new(
            self.connection.send((request, self.destination)),
            self.destination,
        )
    }
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.connection
            .poll_ready(cx)
            .map_err(|error| DnsClientError::Protocol(error.into()))
    }
}

impl PoolableConnection<Message> for DnsUdpConnection {
    fn is_open(&self) -> bool {
        //UDP is always open
        true
    }

    fn can_share(&self) -> bool {
        //UDP can always be shared
        true
    }

    fn reuse(&mut self) -> Option<Self> {
        //UDP can always be re-used
        Some(self.clone())
    }
}

/// A response from a UDP server.
///
/// Responses are matched to requests by ID, which an attacker who can send
/// datagrams to the socket might guess. A response which did not come from the
/// address the request was sent to is refused.
#[derive(Debug)]
#[pin_project::pin_project]
#[allow(clippy::type_complexity)]
pub struct DnsUdpConnectionFuture {
    #[pin]
    future: ResponseFuture<
        UdpFramed<DnsCodec<Message, Message>, Arc<UdpSocket>>,
        (Message, SocketAddr),
        (Message, SocketAddr),
    >,
    destination: SocketAddr,
}

impl DnsUdpConnectionFuture {
    #[allow(clippy::type_complexity)]
    fn new(
        future: ResponseFuture<
            UdpFramed<DnsCodec<Message, Message>, Arc<UdpSocket>>,
            (Message, SocketAddr),
            (Message, SocketAddr),
        >,
        destination: SocketAddr,
    ) -> Self {
        Self {
            future,
            destination,
        }
    }
}

impl Future for DnsUdpConnectionFuture {
    type Output = Result<Message, DnsClientError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match ready!(this.future.poll(cx)) {
            Ok((response, source)) if source == *this.destination => Poll::Ready(Ok(response)),
            Ok((_, source)) => {
                counter!(telemetry::RESPONSES_INVALID, "reason" => "wrong_source").increment(1);
                tracing::debug!(
                    dns.address = %this.destination,
                    source = %source,
                    "response from the wrong address"
                );
                Poll::Ready(Err(DnsClientError::InvalidResponse(format!(
                    "response from {source}, but the request was sent to {}",
                    this.destination
                ))))
            }
            Err(error) => Poll::Ready(Err(DnsClientError::Protocol(error.into()))),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsUdpConnectionConfiguration {
    /// Remote address to use for destination of outbound DNS requests
    pub remote_addr: SocketAddr,

    /// Local address to bind the UDP socket to for listening.
    pub local_addr: SocketAddr,

    /// Configuration for the connection manager for sharing connections
    pub manager: ConnectionManagerConfig,

    /// Enable background worker for this UDP connection
    pub worker: bool,
}

impl DnsUdpConnectionConfiguration {
    /// Builds a shared service for the UDP connection.
    pub fn build(self) -> SharedService<Message, Message, DnsClientError> {
        let codec: DnsCodec<Message, Message> = DnsCodec::new_for_protocol(Protocol::Udp);
        let transport = DnsUdpTransport::new(self.local_addr, self.remote_addr);
        let protocol = DnsUdpProtocol::new(codec, /* spawn worker */ self.worker);

        let svc = tower::ServiceBuilder::new().map_err(Into::into).service(
            ConnectionManagerService::new(
                transport,
                protocol,
                ClientExecutorService::new(),
                self.manager,
            ),
        );

        SharedService::new(svc)
    }
}
