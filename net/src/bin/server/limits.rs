//! Limits on what clients can ask of the server: connections held open, queries
//! per second, and recursions running at once.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use chateau::{
    info::{ConnectionInfo, HasConnectionInfo},
    server::Accept,
};
use futures::future::BoxFuture;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use ipnet::IpNet;
use metrics::counter;
use parking_lot::Mutex;
use pin_project::pin_project;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tower::{
    Layer as _, ServiceExt as _,
    limit::{ConcurrencyLimit, GlobalConcurrencyLimitLayer},
    load_shed::LoadShed,
};
use walnut_dns::{
    authority::LookupError,
    cache::QueryLookup,
    error::HickoryError,
    messages::{DnsQuery, server::Decoded},
    telemetry,
};
use walnut_proto::op::{Message, ResponseCode};

use crate::config::LimitsSection;

/// Over UDP, one in this many queries over the limit is answered as truncated.
const SLIP: usize = 3;

/// How often clients which have not been heard from are forgotten.
const FORGET_EVERY: Duration = Duration::from_secs(60);

/// Count something a limit turned away.
fn count(limit: &'static str, transport: &'static str) {
    counter!(telemetry::SERVER_LIMITED, "limit" => limit, "transport" => transport).increment(1);
}

/// What counts as one client: an IPv4 address, or an IPv6 /64, as one host has
/// the whole of a /64 to send from.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.into(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64)).into(),
    }
}

fn contains(networks: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    networks.iter().any(|net| net.contains(&ip))
}

/// The limits of one server, shared by everything which serves.
#[derive(Debug)]
pub(crate) struct Limits {
    exempt: Vec<IpNet>,
    rate: Option<DefaultKeyedRateLimiter<Option<IpAddr>>>,
    slipped: AtomicUsize,
    connections: Option<Arc<Semaphore>>,
    connections_per_client: Option<usize>,
    open: Mutex<HashMap<IpAddr, usize>>,
}

impl Limits {
    pub(crate) fn new(config: &LimitsSection) -> Arc<Self> {
        let rate = config.queries_per_second.map(|rate| {
            let quota = Quota::per_second(rate).allow_burst(config.burst.unwrap_or(rate));
            RateLimiter::keyed(quota)
        });
        Arc::new(Self {
            exempt: config.exempt.clone(),
            rate,
            slipped: AtomicUsize::new(0),
            connections: config
                .connections
                .map(|limit| Arc::new(Semaphore::new(limit.get()))),
            connections_per_client: config.connections_per_client.map(|limit| limit.get()),
            open: Mutex::new(HashMap::new()),
        })
    }

    /// Forget idle clients from time to time, so that they do not pile up.
    pub(crate) async fn forget_idle_clients(self: Arc<Self>) {
        let Some(rate) = &self.rate else { return };
        let mut interval = tokio::time::interval(FORGET_EVERY);
        loop {
            interval.tick().await;
            rate.retain_recent();
            rate.shrink_to_fit();
        }
    }

    /// May `client` make another query now? Clients nobody can name share one
    /// allowance.
    pub(crate) fn allow_query(&self, client: Option<IpAddr>, transport: &'static str) -> bool {
        let Some(rate) = &self.rate else { return true };
        if client.is_some_and(|ip| contains(&self.exempt, ip)) {
            return true;
        }
        let allowed = rate.check_key(&client.map(client_key)).is_ok();
        if !allowed {
            count("rate", transport);
        }
        allowed
    }

    /// Make room for a connection, held until the permit is dropped. `client` is
    /// `None` when the connection is not from a single client, as from a proxy.
    pub(crate) fn connect(
        self: &Arc<Self>,
        client: Option<IpAddr>,
        transport: &'static str,
    ) -> Option<ConnectionPermit> {
        let total = match &self.connections {
            Some(connections) => match connections.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    count("connections", transport);
                    return None;
                }
            },
            None => None,
        };

        let client = client
            .filter(|ip| self.connections_per_client.is_some() && !contains(&self.exempt, *ip))
            .map(client_key);
        if let Some(client) = client {
            let mut open = self.open.lock();
            let held = open.entry(client).or_default();
            if Some(*held) >= self.connections_per_client {
                count("connections_per_client", transport);
                return None;
            }
            *held += 1;
        }

        Some(ConnectionPermit {
            limits: self.clone(),
            client,
            _total: total,
        })
    }
}

/// A connection's place within the limits.
#[derive(Debug)]
pub(crate) struct ConnectionPermit {
    limits: Arc<Limits>,
    client: Option<IpAddr>,
    _total: Option<OwnedSemaphorePermit>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let Some(client) = self.client else { return };
        let mut open = self.limits.open.lock();
        if let Some(held) = open.get_mut(&client) {
            *held -= 1;
            if *held == 0 {
                open.remove(&client);
            }
        }
    }
}

/// An acceptor which closes connections there is no room for.
#[derive(Debug)]
#[pin_project]
pub(crate) struct LimitedAcceptor<A> {
    #[pin]
    inner: A,
    limits: Arc<Limits>,
    transport: &'static str,
}

impl<A> LimitedAcceptor<A> {
    pub(crate) fn new(inner: A, limits: Arc<Limits>, transport: &'static str) -> Self {
        Self {
            inner,
            limits,
            transport,
        }
    }
}

impl<A> Accept for LimitedAcceptor<A>
where
    A: Accept,
    A::Connection: HasConnectionInfo,
    <A::Connection as HasConnectionInfo>::Addr: Clone + Into<SocketAddr>,
{
    type Connection = Limited<A::Connection>;
    type Error = A::Error;

    fn poll_accept(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Connection, Self::Error>> {
        let mut this = self.project();
        loop {
            let io = ready!(this.inner.as_mut().poll_accept(cx))?;
            let peer: SocketAddr = io.info().remote_addr().clone().into();
            // Without room, the connection is dropped, which closes it.
            if let Some(permit) = this.limits.connect(Some(peer.ip()), this.transport) {
                return Poll::Ready(Ok(Limited {
                    io,
                    _permit: permit,
                }));
            }
        }
    }
}

/// A connection which counts towards the limits while it is open.
#[derive(Debug)]
#[pin_project]
pub(crate) struct Limited<IO> {
    #[pin]
    io: IO,
    _permit: ConnectionPermit,
}

impl<IO: HasConnectionInfo> HasConnectionInfo for Limited<IO> {
    type Addr = IO::Addr;

    fn info(&self) -> ConnectionInfo<Self::Addr> {
        self.io.info()
    }
}

impl<IO: AsyncRead> AsyncRead for Limited<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.project().io.poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite> AsyncWrite for Limited<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().io.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().io.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().io.poll_shutdown(cx)
    }
}

/// How a transport turns away a query over the rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OverLimit {
    /// The source address may be forged, so mostly say nothing. Now and then
    /// answer as truncated, so that a real client asks again over TCP.
    Udp,
    /// Answer REFUSED, on the transport with this name.
    Refuse(&'static str),
}

/// Applies the rate limit to DNS requests, by the address they came from.
#[derive(Debug, Clone)]
pub(crate) struct RateLimit<S> {
    inner: S,
    limits: Arc<Limits>,
    over: OverLimit,
}

impl<S> RateLimit<S> {
    pub(crate) fn new(inner: S, limits: Arc<Limits>, over: OverLimit) -> Self {
        Self {
            inner,
            limits,
            over,
        }
    }
}

/// An empty response to `request`, with its question.
fn reply(request: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.queries = request.queries.clone();
    reply
}

impl<S> tower::Service<Decoded<Message>> for RateLimit<S>
where
    S: tower::Service<Decoded<Message>, Response = Message, Error = HickoryError>,
    S::Future: Send + 'static,
{
    type Response = Message;
    type Error = HickoryError;
    type Future = BoxFuture<'static, Result<Message, HickoryError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Decoded<Message>) -> Self::Future {
        let transport = match self.over {
            OverLimit::Udp => "udp",
            OverLimit::Refuse(transport) => transport,
        };
        let client = request.peer().map(|peer| peer.ip());
        if self.limits.allow_query(client, transport) {
            return Box::pin(self.inner.call(request));
        }

        let response = match self.over {
            OverLimit::Refuse(_) => Ok(reply(&request, ResponseCode::Refused)),
            OverLimit::Udp
                if self
                    .limits
                    .slipped
                    .fetch_add(1, Ordering::Relaxed)
                    .is_multiple_of(SLIP) =>
            {
                let mut response = reply(&request, ResponseCode::NoError);
                response.metadata.truncation = true;
                Ok(response)
            }
            // An error with no response code: nothing is sent.
            OverLimit::Udp => Err(HickoryError::Closed),
        };
        Box::pin(std::future::ready(response))
    }
}

/// Lets only so many recursions run at once, and answers SERVFAIL to the rest.
///
/// A place is taken when a query is made, not when the service is polled for
/// readiness: every connection does that before it has anything to ask, so
/// idle ones would otherwise hold all the places.
#[derive(Debug)]
pub(crate) struct RecursionLimit<R> {
    limited: LoadShed<ConcurrencyLimit<R>>,
}

impl<R> RecursionLimit<R> {
    pub(crate) fn new(resolver: R, limit: Option<usize>) -> Self {
        let limit = limit.unwrap_or(Semaphore::MAX_PERMITS);
        Self {
            limited: LoadShed::new(GlobalConcurrencyLimitLayer::new(limit).layer(resolver)),
        }
    }
}

impl<R: Clone> Clone for RecursionLimit<R> {
    fn clone(&self) -> Self {
        Self {
            limited: self.limited.clone(),
        }
    }
}

impl<R> tower::Service<DnsQuery> for RecursionLimit<R>
where
    R: tower::Service<DnsQuery, Response = QueryLookup, Error = LookupError>
        + Clone
        + Send
        + 'static,
    R::Future: Send + 'static,
{
    type Response = QueryLookup;
    type Error = LookupError;
    type Future = BoxFuture<'static, Result<QueryLookup, LookupError>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, query: DnsQuery) -> Self::Future {
        let limited = self.limited.clone();
        Box::pin(async move {
            limited.oneshot(query).await.map_err(|error| {
                match error.downcast::<LookupError>() {
                    Ok(error) => *error,
                    // The only other error is that there was no place.
                    Err(_) => {
                        count("recursions", "any");
                        LookupError::ResponseCode(ResponseCode::ServFail)
                    }
                }
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroUsize};

    use super::*;

    fn limits(config: LimitsSection) -> Arc<Limits> {
        Limits::new(&config)
    }

    fn ip(ip: &str) -> Option<IpAddr> {
        Some(ip.parse().unwrap())
    }

    fn one_query() -> LimitsSection {
        LimitsSection {
            queries_per_second: NonZeroU32::new(1),
            exempt: vec!["127.0.0.0/8".parse().unwrap()],
            ..LimitsSection::default()
        }
    }

    #[test]
    fn nothing_is_limited_by_default() {
        let limits = limits(LimitsSection::default());
        let held: Vec<_> = (0..1000)
            .map(|_| limits.connect(ip("192.0.2.1"), "tcp").unwrap())
            .collect();
        assert!((0..1000).all(|_| limits.allow_query(ip("192.0.2.1"), "udp")));
        drop(held);
    }

    #[test]
    fn each_client_has_its_own_allowance() {
        let limits = limits(one_query());
        assert!(limits.allow_query(ip("192.0.2.1"), "udp"));
        assert!(!limits.allow_query(ip("192.0.2.1"), "udp"));
        assert!(!limits.allow_query(ip("::ffff:192.0.2.1"), "tcp"));
        assert!(limits.allow_query(ip("192.0.2.2"), "udp"));

        // One /64 is one client.
        assert!(limits.allow_query(ip("2001:db8::1"), "udp"));
        assert!(!limits.allow_query(ip("2001:db8::2"), "udp"));
        assert!(limits.allow_query(ip("2001:db8:0:1::1"), "udp"));

        assert!((0..10).all(|_| limits.allow_query(ip("127.0.0.1"), "udp")));
        assert!(limits.allow_query(None, "https"));
        assert!(!limits.allow_query(None, "https"));
    }

    #[test]
    fn connections_are_counted_until_dropped() {
        let limits = limits(LimitsSection {
            connections: NonZeroUsize::new(3),
            connections_per_client: NonZeroUsize::new(2),
            ..LimitsSection::default()
        });
        let first = limits.connect(ip("192.0.2.1"), "tcp").unwrap();
        let _second = limits.connect(ip("192.0.2.1"), "tcp").unwrap();
        assert!(limits.connect(ip("192.0.2.1"), "tcp").is_none());

        // A proxy has no limit of its own, but takes a place.
        let proxy = limits.connect(None, "https").unwrap();
        assert!(limits.connect(ip("192.0.2.2"), "tcp").is_none());

        drop((first, proxy));
        let _third = limits.connect(ip("192.0.2.1"), "tcp").unwrap();
        let _other = limits.connect(ip("192.0.2.2"), "tcp").unwrap();
    }

    #[tokio::test]
    async fn udp_over_the_limit_is_mostly_dropped() {
        let inner = tower::service_fn(|request: Decoded<Message>| {
            std::future::ready(Ok::<_, HickoryError>(request.into_inner()))
        });
        let mut service = RateLimit::new(inner, limits(one_query()), OverLimit::Udp);
        let request = || {
            Decoded::new(Message::query(), Default::default())
                .with_peer("192.0.2.1:53".parse().unwrap())
        };
        let mut outcomes = Vec::new();
        for _ in 0..7 {
            let response = tower::Service::call(&mut service, request()).await;
            outcomes.push(response.ok().map(|r| r.metadata.truncation));
        }
        let (allowed, dropped, truncated) = (Some(false), None, Some(true));
        assert_eq!(
            outcomes,
            [
                allowed, truncated, dropped, dropped, truncated, dropped, dropped
            ]
        );
    }
}
