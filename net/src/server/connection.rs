//! TCP Protocol for DNS

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::{fmt, io};

use chateau::info::HasConnectionInfo;
use chateau::server::Connection;
use futures::stream::FuturesUnordered;
use futures::{Sink, Stream, TryStream};
use tokio::io::{AsyncRead, AsyncWrite};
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
        }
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
        Self::new(
            service,
            DnsFramedStream::new_without_address(stream, protocol),
        )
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
        Self::new(service, DnsFramedStream::new(stream, protocol))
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
                ready!(this.codec.poll_ready(cx))?;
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

impl<S, F> Future for DnsConnection<S, F>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    F: Stream<Item = Result<DnsRequest, CodecError>>
        + Sink<(Message, SocketAddr), Error = CodecError>,
{
    type Output = Result<(), HickoryError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            // Write as much as we can before pending.
            if let Poll::Ready(Err(error)) = self.as_mut().poll_write(cx) {
                debug!(%error, "write error");
                return Err(error).into();
            };

            // Read and start new tasks only if we are still running.
            if !self.cancelled {
                match self.as_mut().poll_read(cx) {
                    Poll::Ready(Ok(ReadAction::Terminated)) => {
                        trace!("Read terminated: cancel");
                        let this = self.as_mut().project();
                        *this.cancelled = true;
                    }

                    // Since we just spawned a task, poll_write probably won't succeed,
                    // but it will register a wakeup when the taks completes.
                    Poll::Ready(Ok(ReadAction::Spawned)) => {
                        if let Err(error) = ready!(self.as_mut().poll_write(cx)) {
                            debug!(%error, "write error");
                            return Err(error).into();
                        }
                    }
                    Poll::Ready(Err(error)) => {
                        debug!(%error, "read error");
                        return Err(error).into();
                    }
                    Poll::Pending if self.tasks.is_empty() => {
                        // No more tasks to poll, but there might be data sitting
                        // in the outbound buffer.
                        ready!(self.as_mut().project().codec.poll_flush(cx)).inspect_err(
                            |error| {
                                debug!(%error, "flush error");
                            },
                        )?;
                        return Poll::Pending;
                    }
                    Poll::Pending => {
                        return Poll::Pending;
                    }
                }
            } else if self.tasks.is_empty() {
                // Cancelled, flush and close writer.
                return self.as_mut().poll_shutdown(cx);
            } else {
                // Tasks are still running.
                return Poll::Pending;
            }
        }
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
