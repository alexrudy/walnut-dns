//! TCP Protocol for DNS

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use std::{fmt, io};

use chateau::info::HasConnectionInfo;
use chateau::server::Connection;
use futures::stream::FuturesUnordered;
use futures::{Sink, Stream, TryStream};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, Sleep};
use tokio_util::codec::Framed;
use tracing::instrument::Instrumented;
use tracing::{Instrument, debug, debug_span, trace, trace_span};

use crate::codec::{CodecError, DnsCodec, DnsCodecRecovery, DnsRequest};
use crate::error::HickoryError;
use crate::messages::Protocol;
use crate::messages::server::Decoded;
use walnut_proto::op::Message;

#[pin_project::pin_project]
pub struct DnsFramedStream<IO> {
    addr: Option<SocketAddr>,

    #[pin]
    codec: Framed<IO, DnsCodecRecovery<Message, Decoded<Message>>>,
    protocol: Protocol,
}

impl<IO> DnsFramedStream<IO>
where
    IO: AsyncRead + AsyncWrite + HasConnectionInfo,
    IO::Addr: Into<SocketAddr> + Clone,
{
    pub fn new(stream: IO, protocol: Protocol) -> Self {
        let remote = stream.info().remote_addr().clone().into();
        Self {
            addr: Some(remote),
            codec: Framed::new(
                stream,
                DnsCodecRecovery::new(DnsCodec::new_for_protocol(protocol)),
            ),
            protocol,
        }
    }
}

impl<IO> DnsFramedStream<IO>
where
    IO: AsyncRead + AsyncWrite,
{
    pub fn new_without_address(stream: IO, protocol: Protocol) -> Self {
        Self {
            addr: None,
            codec: Framed::new(
                stream,
                DnsCodecRecovery::new(DnsCodec::new_for_protocol(protocol)),
            ),
            protocol,
        }
    }
}

impl<IO> Sink<(Message, SocketAddr)> for DnsFramedStream<IO>
where
    IO: AsyncRead + AsyncWrite,
{
    type Error = CodecError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().codec.poll_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: (Message, SocketAddr)) -> Result<(), Self::Error> {
        let (message, addr) = item;
        if let Some(reference) = self.addr {
            sanitize_address(&addr)?;
            if reference != addr {
                return Err(CodecError::IO(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Incorrect address for stream ({reference}): {addr}"),
                )));
            }
        }

        self.project().codec.start_send(message)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().codec.poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().codec.poll_close(cx)
    }
}

impl<IO> Stream for DnsFramedStream<IO>
where
    IO: AsyncRead + AsyncWrite,
{
    type Item = Result<DnsRequest, CodecError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        this.codec.as_mut().poll_next(cx).map(|r| {
            r.map(|r| {
                r.map(|msg| {
                    if let Some(addr) = *this.addr {
                        msg.with_address(addr, *this.protocol)
                    } else {
                        msg.without_address(*this.protocol)
                    }
                })
            })
        })
    }
}

enum ServiceState<S> {
    Pending(Option<S>),
    Ready(Option<S>),
}

#[pin_project::pin_project(project=AddressStateProject)]
enum AddressFutureState<F> {
    Future(#[pin] F),
    Done(Option<Message>),
}

#[pin_project::pin_project]
struct AddressedFuture<F> {
    #[pin]
    state: AddressFutureState<F>,
    addr: SocketAddr,
}

impl<F> AddressedFuture<F> {
    fn future(future: F, addr: SocketAddr) -> Self {
        Self {
            state: AddressFutureState::Future(future),
            addr,
        }
    }

    fn done(message: Message, addr: SocketAddr) -> Self {
        Self {
            state: AddressFutureState::Done(Some(message)),
            addr,
        }
    }
}

impl<F> Future for AddressedFuture<F>
where
    F: Future<Output = Result<Message, HickoryError>>,
{
    type Output = Result<(Message, SocketAddr), HickoryError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.state.project() {
            AddressStateProject::Future(future) => ready!(future.poll(cx)),
            AddressStateProject::Done(message) => Ok(message.take().expect("polled after done")),
        }
        .map(|message| (message, *this.addr))
        .into()
    }
}

/// The most queries one stream may have waiting for answers before no more are read
/// from it, unless set otherwise. UDP is not limited here, as every client shares
/// the one socket.
const DEFAULT_MAX_PIPELINED: usize = 100;

struct IdleTimer {
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

#[pin_project::pin_project]
pub struct DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    service: ServiceState<S>,
    #[pin]
    codec: F,
    codec_send_ready: bool,

    #[pin]
    tasks: FuturesUnordered<Instrumented<AddressedFuture<S::Future>>>,
    cancelled: bool,

    idle: Option<IdleTimer>,
    /// A query was read, or a response written, since the timer was last checked.
    progressed: bool,
    /// The client is not taking responses as fast as they are ready.
    write_blocked: bool,
    /// Stop reading while this many queries are being worked on.
    max_tasks: usize,
}

impl<S, F> DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    pub fn new(service: S, codec: F) -> Self {
        Self {
            service: ServiceState::Pending(Some(service)),
            codec,
            codec_send_ready: false,
            tasks: FuturesUnordered::new(),
            cancelled: false,
            idle: None,
            progressed: false,
            write_blocked: false,
            max_tasks: usize::MAX,
        }
    }

    /// Read no more queries while `limit` of them are waiting for answers, rather
    /// than the default of 100 for a stream.
    pub fn with_max_pipelined(mut self, limit: NonZeroUsize) -> Self {
        self.max_tasks = limit.get();
        self
    }

    /// Close the connection once it has been idle for `timeout`. For streams only,
    /// and must be called within a tokio runtime.
    ///
    /// Idle means that no whole query has arrived and no response has been written,
    /// while the server is not working on an answer. So this also bounds a TLS
    /// handshake, a query which arrives a few bytes at a time, and a client which
    /// does not read its responses.
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle = Some(IdleTimer {
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        });
        self
    }
}

impl<S, IO> DnsConnection<S, DnsFramedStream<IO>>
where
    IO: AsyncRead + AsyncWrite,
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    /// Creates a new `DnsFramedStream` without an address, meaning that
    /// no address validation is performed on send.
    pub fn streamed_unprotected(service: S, stream: IO, protocol: Protocol) -> Self {
        let mut connection = Self::new(
            service,
            DnsFramedStream::new_without_address(stream, protocol),
        );
        connection.max_tasks = DEFAULT_MAX_PIPELINED;
        connection
    }
}

impl<S, IO> DnsConnection<S, DnsFramedStream<IO>>
where
    IO: AsyncRead + AsyncWrite + HasConnectionInfo,
    IO::Addr: Into<SocketAddr> + Clone,
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    /// Creates a new `DnsFramedStream` with an address, meaning that
    /// address validation is performed on send.
    pub fn streamed(service: S, stream: IO, protocol: Protocol) -> Self {
        let mut connection = Self::new(service, DnsFramedStream::new(stream, protocol));
        connection.max_tasks = DEFAULT_MAX_PIPELINED;
        connection
    }
}

impl<S, F> fmt::Debug for DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DNSConnection").finish()
    }
}

enum ReadAction {
    Spawned,
    Terminated,
}

impl<S, F> DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    F: Stream<Item = Result<DnsRequest, CodecError>>,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ReadAction, HickoryError>> {
        let mut this = self.as_mut().project();
        match this.service {
            ServiceState::Pending(svc) => {
                ready!(svc.as_mut().expect("service available").poll_ready(cx))?;
                *this.service = ServiceState::Ready(svc.take());
            }
            ServiceState::Ready(_) => {}
        }

        loop {
            match ready!(this.codec.as_mut().try_poll_next(cx)) {
                Some(Ok(DnsRequest::Message(message))) => {
                    trace!("Recieved message");

                    let id = message.message.metadata.id;
                    let addr = message.src;

                    let mut svc = match this.service {
                        ServiceState::Pending(_) => None,
                        ServiceState::Ready(svc) => svc.take(),
                    }
                    .expect("service polled to ready");

                    let future = svc.call(message.message);
                    this.tasks.push(
                        AddressedFuture::future(future, addr)
                            .instrument(debug_span!(parent: None, "message", %id)),
                    );
                    trace!(%id, "Spawned task");
                    // A client which only sends, and never reads, is not making progress.
                    *this.progressed |= !*this.write_blocked;
                    *this.service = ServiceState::Pending(Some(svc));
                    return Ok(ReadAction::Spawned).into();
                }
                Some(Ok(DnsRequest::Failed((reply, addr)))) => {
                    let id = reply.id;
                    this.tasks.push(
                        AddressedFuture::done(reply, addr)
                            .instrument(trace_span!(parent: None, "message", %id)),
                    );
                    trace!(%id, "Spawned error response");
                    *this.progressed |= !*this.write_blocked;
                    return Ok(ReadAction::Spawned).into();
                }

                Some(Err(CodecError::DropMessage(error, _)))
                | Some(Err(CodecError::Protocol(error))) => {
                    trace!(%error, "dropping message, codec error");
                }
                Some(Err(CodecError::IO(error))) => {
                    trace!("Codec IO Error");
                    return Err(HickoryError::Recv(error)).into();
                }
                Some(Err(CodecError::FailedMessage(_, response_code))) => {
                    trace!(%response_code, "dropping message, codec error");
                }
                None => {
                    trace!("Codec Empty");
                    return Ok(ReadAction::Terminated).into();
                }
            }
        }
    }
}

impl<S, F> DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    fn poll_tasks(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<(Message, SocketAddr)>, HickoryError>> {
        loop {
            match ready!(self.as_mut().project().tasks.try_poll_next(cx)) {
                Some(Ok((message, addr))) => {
                    trace!(id=%message.metadata.id, "Service provided response");
                    return Ok(Some((message, addr))).into();
                }
                // Anyone can send a request which fails without a response, so
                // this is not worth a warning. A panic in a handler is.
                Some(Err(error @ HickoryError::Panic(_))) => {
                    tracing::error!(%error, "request handler panicked");
                }
                Some(Err(error)) => {
                    debug!(%error, "request ended without a response");
                }
                None => return Ok(None).into(),
            }
        }
    }
}

impl<S, F> DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    F: Sink<(Message, SocketAddr), Error = CodecError>,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), HickoryError>> {
        loop {
            if !self.codec_send_ready {
                let this = self.as_mut().project();
                let ready = this.codec.poll_ready(cx);
                *this.write_blocked = ready.is_pending();
                ready!(ready)?;
                *this.codec_send_ready = true;
            }

            let message = match ready!(self.as_mut().poll_tasks(cx))? {
                Some(message) => message,
                None => {
                    return Ok(()).into();
                }
            };

            let this = self.as_mut().project();
            trace!(id=%message.0.id, "Writing message");
            *this.codec_send_ready = false;
            this.codec.start_send(message).map_err(HickoryError::from)?;
            *this.progressed = true;
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), HickoryError>> {
        self.as_mut()
            .project()
            .codec
            .poll_close(cx)
            .map_err(Into::into)
    }
}

impl<S, F> DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    /// Ready when the connection has been idle for too long.
    fn poll_idle(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.project();
        let Some(idle) = this.idle else {
            return Poll::Pending;
        };

        let resolving = !this.tasks.is_empty() && !*this.write_blocked;
        if std::mem::take(this.progressed) || resolving {
            idle.sleep.as_mut().reset(Instant::now() + idle.timeout);
        }
        if resolving {
            // The answer will wake the connection.
            return Poll::Pending;
        }
        idle.sleep.as_mut().poll(cx)
    }
}

impl<S, F> Future for DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    F: Stream<Item = Result<DnsRequest, CodecError>>
        + Sink<(Message, SocketAddr), Error = CodecError>,
{
    type Output = Result<(), HickoryError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(result) = self.as_mut().poll_io(cx) {
            return Poll::Ready(result);
        }
        ready!(self.poll_idle(cx));
        debug!("closing idle connection");
        Poll::Ready(Ok(()))
    }
}

impl<S, F> DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    F: Stream<Item = Result<DnsRequest, CodecError>>
        + Sink<(Message, SocketAddr), Error = CodecError>,
{
    fn poll_io(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), HickoryError>> {
        loop {
            // Write as much as we can before pending.
            if let Poll::Ready(Err(error)) = self.as_mut().poll_write(cx) {
                debug!(%error, "write error");
                return Err(error).into();
            };

            // Read and start new tasks only if we are still running.
            if !self.cancelled {
                if self.tasks.len() >= self.max_tasks {
                    // A finished task will wake the connection.
                    return self.poll_flush(cx);
                }
                match self.as_mut().poll_read(cx) {
                    Poll::Ready(Ok(ReadAction::Terminated)) => {
                        trace!("Read terminated: cancel");
                        let this = self.as_mut().project();
                        *this.cancelled = true;
                    }

                    // Go around again: to write what is ready, and to read more while
                    // this query is worked on. Not while the client is not reading,
                    // or answers would pile up.
                    Poll::Ready(Ok(ReadAction::Spawned)) => {
                        if let Poll::Ready(Err(error)) = self.as_mut().poll_write(cx) {
                            debug!(%error, "write error");
                            return Err(error).into();
                        }
                        if self.write_blocked {
                            return Poll::Pending;
                        }
                    }
                    Poll::Ready(Err(error)) => {
                        debug!(%error, "read error");
                        return Err(error).into();
                    }
                    // Nothing to read. There might be answers sitting in the
                    // outbound buffer, with or without tasks still running.
                    Poll::Pending => return self.poll_flush(cx),
                }
            } else if self.tasks.is_empty() {
                // Cancelled, flush and close writer.
                return self.as_mut().poll_shutdown(cx);
            } else {
                // Tasks are still running.
                return self.poll_flush(cx);
            }
        }
    }

    /// Send what has been written. Never ready, unless that fails.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), HickoryError>> {
        if let Err(error) = ready!(self.project().codec.poll_flush(cx)) {
            debug!(%error, "flush error");
            return Poll::Ready(Err(error.into()));
        }
        Poll::Pending
    }
}

impl<S, F> Connection for DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
{
    fn graceful_shutdown(self: Pin<&mut Self>) {
        *self.project().cancelled = true;
    }
}

fn sanitize_address(address: &SocketAddr) -> Result<(), io::Error> {
    if let IpAddr::V4(addr) = address.ip()
        && addr.is_broadcast()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "broadcast addresses are not supported",
        ));
    }

    if address.ip().is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unspecified addresses are not supported",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
    use tokio::task::JoinHandle;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(10);

    /// A connection which answers each query after `delay`, and the client's end of it.
    fn connect(
        delay: Duration,
        buffer: usize,
    ) -> (DuplexStream, JoinHandle<Result<(), HickoryError>>) {
        let (client, server) = tokio::io::duplex(buffer);
        let service = tower::service_fn(move |request: Decoded<Message>| {
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok::<_, HickoryError>(request.into_inner())
            })
        });
        let connection = DnsConnection::streamed_unprotected(service, server, Protocol::Tcp)
            .with_idle_timeout(TIMEOUT);
        (client, tokio::spawn(connection))
    }

    /// A query, with its length as sent over a stream.
    fn query() -> Vec<u8> {
        let mut message = vec![0, 17, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend([0, 0, 1, 0, 1]); // The root name, type A, class IN.
        message
    }

    async fn closed_after(
        connection: JoinHandle<Result<(), HickoryError>>,
        start: Instant,
    ) -> Duration {
        let limit = Duration::from_secs(600);
        let finished = tokio::time::timeout(limit, connection).await;
        finished.expect("connection was not closed").unwrap().ok();
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_query_does_not_hold_up_the_next() {
        let (mut client, server) = tokio::io::duplex(1024);
        let service = tower::service_fn(|request: Decoded<Message>| {
            Box::pin(async move {
                let message = request.into_inner();
                if message.metadata.id == 1 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Ok::<_, HickoryError>(message)
            })
        });
        tokio::spawn(DnsConnection::streamed_unprotected(
            service,
            server,
            Protocol::Tcp,
        ));

        let start = Instant::now();
        let mut answered = Vec::new();
        for id in [1, 2] {
            let mut query = query();
            query[3] = id;
            client.write_all(&query).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for _ in 0..2 {
            let length = client.read_u16().await.unwrap();
            let mut response = vec![0; length.into()];
            client.read_exact(&mut response).await.unwrap();
            answered.push((response[1], start.elapsed().as_secs()));
        }
        assert_eq!(answered, [(2, 0), (1, 5)]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_more_is_read_than_may_be_pipelined() {
        let (mut client, server) = tokio::io::duplex(1024);
        let service = tower::service_fn(|request: Decoded<Message>| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok::<_, HickoryError>(request.into_inner())
            })
        });
        let connection = DnsConnection::streamed_unprotected(service, server, Protocol::Tcp)
            .with_max_pipelined(NonZeroUsize::MIN);
        tokio::spawn(connection);

        let start = Instant::now();
        client.write_all(&query()).await.unwrap();
        client.write_all(&query()).await.unwrap();
        let mut answered = Vec::new();
        for _ in 0..2 {
            let length = client.read_u16().await.unwrap();
            let mut response = vec![0; length.into()];
            client.read_exact(&mut response).await.unwrap();
            answered.push(start.elapsed().as_secs());
        }
        // The second is not started until the first is done.
        assert_eq!(answered, [5, 10]);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_client_is_disconnected() {
        let (_client, connection) = connect(Duration::ZERO, 1024);
        assert_eq!(closed_after(connection, Instant::now()).await, TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_trickle_of_bytes_does_not_hold_the_connection_open() {
        let (mut client, connection) = connect(Duration::ZERO, 1024);
        let start = Instant::now();
        tokio::spawn(async move {
            for byte in query() {
                if client.write_all(&[byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(TIMEOUT / 2).await;
            }
        });
        assert_eq!(closed_after(connection, start).await, TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_answers_are_not_cut_off() {
        let (mut client, connection) = connect(TIMEOUT * 3, 1024);
        let start = Instant::now();
        client.write_all(&query()).await.unwrap();
        let length = client.read_u16().await.expect("a response");
        let mut response = vec![0; length.into()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(start.elapsed(), TIMEOUT * 3);

        // The idle time starts again once the answer is written.
        assert_eq!(closed_after(connection, start).await, TIMEOUT * 4);
    }

    #[tokio::test(start_paused = true)]
    async fn client_which_never_reads_is_disconnected() {
        let (mut client, connection) = connect(Duration::ZERO, 64);
        let start = Instant::now();
        tokio::spawn(async move {
            while client.write_all(&query()).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        assert!(closed_after(connection, start).await < TIMEOUT * 3);
    }
}
