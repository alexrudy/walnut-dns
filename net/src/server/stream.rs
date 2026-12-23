//! TCP Protocol for DNS

use std::marker::PhantomData;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use chateau::{info::HasConnectionInfo, server::Protocol};
use tokio::io::{AsyncRead, AsyncWrite};
use walnut_proto::op::Message;

use crate::messages::Protocol as DnsProtocol;
use crate::{error::HickoryError, messages::server::Decoded};

use super::connection::{DnsConnection, DnsFramedStream};

#[derive(Debug, Default)]
pub struct DnsOverStream<IO> {
    protocol: DnsProtocol,
    idle_timeout: Option<Duration>,
    max_pipelined: Option<NonZeroUsize>,
    stream: PhantomData<fn(IO)>,
}

impl<IO> DnsOverStream<IO> {
    pub fn tcp() -> Self {
        Self {
            protocol: DnsProtocol::Tcp,
            idle_timeout: None,
            max_pipelined: None,
            stream: PhantomData,
        }
    }

    #[cfg(feature = "tls")]
    pub fn tls() -> Self {
        Self {
            protocol: DnsProtocol::Tls,
            idle_timeout: None,
            max_pipelined: None,
            stream: PhantomData,
        }
    }
}

impl<IO> DnsOverStream<IO> {
    /// Close connections which are idle for `timeout`. They are otherwise kept
    /// until the client closes them. See [`DnsConnection::with_idle_timeout`].
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = Some(timeout);
        self
    }

    /// Change how many queries one connection may have waiting for answers.
    /// See [`DnsConnection::with_max_pipelined`].
    pub fn with_max_pipelined(mut self, limit: NonZeroUsize) -> Self {
        self.max_pipelined = Some(limit);
        self
    }
}

impl<S, IO> Protocol<S, IO, Decoded<Message>> for DnsOverStream<IO>
where
    IO: AsyncRead + AsyncWrite + HasConnectionInfo + 'static,
    IO::Addr: Into<SocketAddr> + Clone,
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError> + 'static,
    S::Future: Send + 'static,
{
    type Response = Message;
    type Error = HickoryError;

    type Connection = DnsConnection<S, DnsFramedStream<IO>>;

    fn serve_connection(&self, stream: IO, service: S) -> Self::Connection {
        let mut connection = DnsConnection::streamed(service, stream, self.protocol);
        if let Some(limit) = self.max_pipelined {
            connection = connection.with_max_pipelined(limit);
        }
        match self.idle_timeout {
            Some(timeout) => connection.with_idle_timeout(timeout),
            None => connection,
        }
    }
}

pub struct DnsOverStreamUnprotected<IO> {
    inner: DnsOverStream<IO>,
}

impl<IO> DnsOverStreamUnprotected<IO> {
    pub fn tcp() -> Self {
        Self {
            inner: DnsOverStream::tcp(),
        }
    }

    #[cfg(feature = "tls")]
    pub fn tls() -> Self {
        Self {
            inner: DnsOverStream::tls(),
        }
    }
}

impl<S, IO> Protocol<S, IO, Decoded<Message>> for DnsOverStreamUnprotected<IO>
where
    IO: AsyncRead + AsyncWrite + 'static,
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError> + 'static,
    S::Future: Send + 'static,
{
    type Response = Message;
    type Error = HickoryError;

    type Connection = DnsConnection<S, DnsFramedStream<IO>>;

    fn serve_connection(&self, stream: IO, service: S) -> Self::Connection {
        DnsConnection::streamed_unprotected(service, stream, self.inner.protocol)
    }
}
