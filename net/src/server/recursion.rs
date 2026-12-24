//! Offering recursion to clients of a server.
//!
//! A server is authoritative for the zones in its catalog and, optionally,
//! recursive for everything else. Recursion is only for clients who are
//! allowed it: an open recursive resolver is a tool for traffic amplification
//! and cache probing. Three pieces cooperate:
//!
//! * [`RecursionConfig`] says who is allowed, and how long a resolution may
//!   take. It is the only thing an operator configures.
//! * [`RecursionGate`] sits at the front of the server, where the client's
//!   address is still known (on [`Decoded`]). It strips the RD bit from
//!   requests by clients who are not allowed recursion, and stamps RA on every
//!   response to say whether recursion was available *to that client*.
//! * [`RecursiveFallback`] sits at the bottom, around the catalog. Names the
//!   catalog is not authoritative for are handed to the recursor, but only if
//!   RD survived the gate.
//!
//! ```text
//! Decoded<Message> ─ RecursionGate ─ MessageMetadata ─ … ─ RecursiveFallback ┬─ Catalog
//!                                                                            └─ Recursor
//! ```
//!
//! A client who is denied recursion is treated as if it had not asked for it:
//! authoritative data is still served, and everything else is REFUSED, just as
//! a server without a recursor behaves.

use crate::telemetry;
use ::metrics::counter;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use walnut_proto::op::{Message, ResponseCode};

use crate::authority::LookupError;
use crate::lookup::QueryLookup;
use crate::messages::server::Decoded;
use crate::messages::{DnsQuery, ResolveContext};

/// Who may use recursion, and for how long a resolution may run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecursionConfig {
    /// Networks of clients who may recurse, like `"192.168.0.0/16"`.
    /// By default only the loopback addresses.
    pub allow: Vec<IpNet>,

    /// Whether a client whose address is not known (some transports do not
    /// report one) may recurse. Off: such clients are denied.
    pub allow_unknown_peer: bool,

    /// The longest a single resolution may take, with all its sub-queries.
    /// Written like `"10s"` in config.
    #[serde(with = "crate::duration")]
    pub timeout: Duration,
}

impl Default for RecursionConfig {
    fn default() -> Self {
        Self {
            allow: vec![
                IpNet::new(Ipv4Addr::LOCALHOST.into(), 8).expect("valid prefix"),
                IpNet::new(Ipv6Addr::LOCALHOST.into(), 128).expect("valid prefix"),
            ],
            allow_unknown_peer: false,
            timeout: Duration::from_secs(10),
        }
    }
}

impl RecursionConfig {
    /// Allow nobody; add networks with [`allow`](Self::allow).
    pub fn deny_all() -> Self {
        Self {
            allow: Vec::new(),
            ..Self::default()
        }
    }

    /// Also allow clients in `network`.
    pub fn allow(mut self, network: IpNet) -> Self {
        self.allow.push(network);
        self
    }

    /// May a client at `peer` use recursion?
    pub fn permits(&self, peer: Option<SocketAddr>) -> bool {
        match peer {
            // An IPv4 client of a dual-stack socket arrives as ::ffff:a.b.c.d.
            Some(peer) => self.permits_ip(peer.ip().to_canonical()),
            None => self.allow_unknown_peer,
        }
    }

    fn permits_ip(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|net| net.contains(&ip))
    }
}

/// Layer for [`RecursionGate`].
#[derive(Debug, Clone)]
pub struct RecursionGateLayer {
    config: RecursionConfig,
}

impl RecursionGateLayer {
    pub fn new(config: RecursionConfig) -> Self {
        Self { config }
    }
}

impl<S> tower::Layer<S> for RecursionGateLayer {
    type Service = RecursionGate<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RecursionGate {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Applies the recursion policy to each request, at the front of the server.
///
/// Takes the request as it came off the wire, so that it can see who sent it,
/// and hands the inner service a plain [`Message`]: when the client is not
/// allowed recursion the message has RD cleared. On the way out, RA is set to
/// whether this client could have recursed, and RD is restored to what the
/// client sent (a response echoes it).
#[derive(Debug, Clone)]
pub struct RecursionGate<S> {
    inner: S,
    config: RecursionConfig,
}

impl<S> RecursionGate<S> {
    pub fn new(inner: S, config: RecursionConfig) -> Self {
        Self { inner, config }
    }
}

impl<S> tower::Service<Decoded<Message>> for RecursionGate<S>
where
    S: tower::Service<Message, Response = Message> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Message;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Message, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Decoded<Message>) -> Self::Future {
        let peer = request.peer();
        let allowed = self.config.permits(peer);
        let mut message = request.into_inner();
        let asked = message.metadata.recursion_desired;
        counter!(
            telemetry::RECURSION_REQUESTS,
            "client" => if allowed { "allowed" } else { "denied" },
            "rd" => if asked { "set" } else { "clear" },
        )
        .increment(1);
        if !allowed {
            if asked {
                // The address is the point of this message: an operator asks
                // "why was my client refused?". Kept at debug, since anyone on
                // the internet can send these.
                tracing::debug!(?peer, "recursion denied");
            }
            message.metadata.recursion_desired = false;
        }

        let future = self.inner.call(message);
        Box::pin(async move {
            let mut response = future.await?;
            response.metadata.recursion_available = allowed;
            response.metadata.recursion_desired = asked;
            Ok(response)
        })
    }
}

/// Layer for [`RecursiveFallback`].
#[derive(Debug, Clone)]
pub struct RecursiveFallbackLayer<R> {
    recursor: R,
    timeout: Duration,
}

impl<R> RecursiveFallbackLayer<R> {
    pub fn new(recursor: R, timeout: Duration) -> Self {
        Self { recursor, timeout }
    }
}

impl<R: Clone, S> tower::Layer<S> for RecursiveFallbackLayer<R> {
    type Service = RecursiveFallback<S, R>;

    fn layer(&self, inner: S) -> Self::Service {
        RecursiveFallback::new(inner, self.recursor.clone(), self.timeout)
    }
}

/// Asks `primary` (the authoritative side, usually a catalog); for names it
/// does not serve, resolves recursively if the client asked.
///
/// "Does not serve" is the catalog's own signal: a REFUSED with nothing in
/// it. If the client did not ask for recursion (or the [`RecursionGate`]
/// took the request away), that REFUSED is the answer.
///
/// Recursive answers are not authoritative, whatever the upstream server
/// claimed, and are not authenticated: the AA and AD bits are cleared.
#[derive(Debug, Clone)]
pub struct RecursiveFallback<P, R> {
    primary: P,
    recursor: R,
    timeout: Duration,
}

impl<P, R> RecursiveFallback<P, R> {
    pub fn new(primary: P, recursor: R, timeout: Duration) -> Self {
        Self {
            primary,
            recursor,
            timeout,
        }
    }
}

/// The catalog's way of saying a name is none of its business.
fn is_not_served(lookup: &QueryLookup) -> bool {
    lookup.response_code() == ResponseCode::Refused && lookup.records().is_empty()
}

impl<P, R> tower::Service<DnsQuery> for RecursiveFallback<P, R>
where
    P: tower::Service<DnsQuery, Response = QueryLookup, Error = LookupError>
        + Clone
        + Send
        + 'static,
    P::Future: Send + 'static,
    R: tower::Service<DnsQuery, Response = QueryLookup, Error = LookupError>
        + Clone
        + Send
        + 'static,
    R::Future: Send + 'static,
{
    type Response = QueryLookup;
    type Error = LookupError;
    type Future = BoxFuture<'static, Result<QueryLookup, LookupError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.primary.poll_ready(cx)
    }

    fn call(&mut self, query: DnsQuery) -> Self::Future {
        let primary = self.primary.clone();
        let mut primary = std::mem::replace(&mut self.primary, primary);
        let recursor = self.recursor.clone();
        let mut recursor = std::mem::replace(&mut self.recursor, recursor);
        let timeout = self.timeout;

        Box::pin(async move {
            let local = primary.call(query.clone()).await?;
            if !is_not_served(&local) {
                counter!(telemetry::RECURSIVE_FALLBACK, "result" => "local").increment(1);
                return Ok(local);
            }
            if !query.recursion_desired() {
                counter!(telemetry::RECURSIVE_FALLBACK, "result" => "refused").increment(1);
                return Ok(local);
            }

            tracing::trace!(name = %query.name(), "not authoritative, recursing");
            let context = ResolveContext::with_deadline(Instant::now() + timeout);
            let result = ready(&mut recursor)
                .await?
                .call(query.with_context(context))
                .await;
            let label = if result.is_ok() { "recursed" } else { "error" };
            counter!(telemetry::RECURSIVE_FALLBACK, "result" => label).increment(1);
            let mut lookup = result?;
            lookup.metadata.authoritative = false;
            lookup.metadata.authentic_data = false;
            Ok(lookup)
        })
    }
}

fn ready<S, R>(service: &mut S) -> impl Future<Output = Result<&mut S, S::Error>>
where
    S: tower::Service<R>,
{
    tower::ServiceExt::ready(service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Catalog;
    use crate::authority::Records as _;
    use crate::catalog::{CatalogStore, InMemoryStore};
    use crate::server::{
        CatalogService, MessageMetadataLayer, ValidateLookupLayer, ValidateRequestLayer,
    };
    use bytes::Bytes;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use tower::{Service, ServiceBuilder, ServiceExt as _, service_fn};
    use walnut_proto::op::{MessageType, Query};
    use walnut_proto::rr::rdata::{A, SOA};
    use walnut_proto::rr::{
        Name, RData, Record, RecordType, SerialNumber, TimeToLive, Zone, ZoneType,
    };

    fn addr(s: &str) -> SocketAddr {
        format!("{s}:5353").parse().unwrap()
    }

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn default_policy_is_loopback_only() {
        let config = RecursionConfig::default();
        assert!(config.permits(Some(addr("127.0.0.1"))));
        assert!(config.permits(Some("[::1]:53".parse().unwrap())));
        assert!(config.permits(Some("[::ffff:127.0.0.1]:53".parse().unwrap())));
        assert!(!config.permits(Some(addr("192.168.1.1"))));
        assert!(!config.permits(Some(addr("8.8.8.8"))));
        assert!(!config.permits(None));
    }

    #[test]
    fn networks_and_unknown_peers() {
        let config = RecursionConfig::deny_all().allow("192.168.0.0/16".parse().unwrap());
        assert!(config.permits(Some(addr("192.168.4.5"))));
        assert!(config.permits(Some("[::ffff:192.168.4.5]:53".parse().unwrap())));
        assert!(!config.permits(Some(addr("192.169.0.1"))));
        assert!(!config.permits(Some(addr("127.0.0.1"))));

        let open = RecursionConfig {
            allow_unknown_peer: true,
            ..RecursionConfig::deny_all()
        };
        assert!(open.permits(None));
        assert!(!open.permits(Some(addr("127.0.0.1"))));
    }

    #[test]
    fn config_reads_from_toml_like_text() {
        let config: RecursionConfig =
            serde_json::from_str(r#"{"allow":["10.0.0.0/8","fd00::/8"],"timeout":"3s"}"#).unwrap();
        assert_eq!(config.allow.len(), 2);
        assert_eq!(config.timeout, Duration::from_secs(3));
        assert!(!config.allow_unknown_peer);
    }

    fn request(rd: bool, peer: Option<&str>) -> Decoded<Message> {
        let mut message = Message::query();
        message.metadata.recursion_desired = rd;
        message.add_query(Query::query(name("example.com."), RecordType::A));
        let decoded = Decoded::new(message, Bytes::new());
        match peer {
            Some(peer) => decoded.with_peer(addr(peer)),
            None => decoded,
        }
    }

    /// Records what the gate lets through.
    #[allow(clippy::type_complexity)]
    fn gate(
        config: RecursionConfig,
    ) -> (
        impl Service<
            Decoded<Message>,
            Response = Message,
            Error = std::convert::Infallible,
            Future = impl Future<Output = Result<Message, std::convert::Infallible>> + Send,
        >,
        Arc<Mutex<Vec<bool>>>,
    ) {
        let seen: Arc<Mutex<Vec<bool>>> = Default::default();
        let log = seen.clone();
        let inner = service_fn(move |message: Message| {
            log.lock().push(message.metadata.recursion_desired);
            let mut response = Message::query();
            response.metadata.message_type = MessageType::Response;
            // The inner service claims what a plain server would.
            response.metadata.recursion_desired = message.metadata.recursion_desired;
            response.metadata.recursion_available = false;
            std::future::ready(Ok(response))
        });
        (RecursionGate::new(inner, config), seen)
    }

    #[tokio::test]
    async fn allowed_clients_recurse_and_are_told_so() {
        let (mut gate, seen) = gate(RecursionConfig::default());
        let response = gate.call(request(true, Some("127.0.0.1"))).await.unwrap();
        assert_eq!(*seen.lock(), [true]);
        assert!(response.metadata.recursion_available);
        assert!(response.metadata.recursion_desired);
    }

    #[tokio::test]
    async fn denied_clients_do_not_recurse_and_are_told_so() {
        let (mut gate, seen) = gate(RecursionConfig::default());
        let response = gate.call(request(true, Some("203.0.113.9"))).await.unwrap();
        // The handler never saw RD...
        assert_eq!(*seen.lock(), [false]);
        // ...but the response still echoes what the client sent.
        assert!(response.metadata.recursion_desired);
        assert!(!response.metadata.recursion_available);
    }

    #[tokio::test]
    async fn ra_reflects_the_client_not_the_request() {
        let (mut gate, _) = gate(RecursionConfig::default());
        // Allowed, but did not ask: recursion is still available to it.
        let response = gate.call(request(false, Some("127.0.0.1"))).await.unwrap();
        assert!(response.metadata.recursion_available);
        assert!(!response.metadata.recursion_desired);
        // Unknown peer: denied.
        let response = gate.call(request(true, None)).await.unwrap();
        assert!(!response.metadata.recursion_available);
    }

    // -- fallback --------------------------------------------------------

    type Asked = Arc<Mutex<Vec<(Name, Option<Instant>)>>>;

    /// A recursor which answers everything with 192.0.2.99, claiming to be authoritative.
    fn recursor() -> (
        impl Service<
            DnsQuery,
            Response = QueryLookup,
            Error = LookupError,
            Future = impl Future<Output = Result<QueryLookup, LookupError>> + Send,
        > + Clone,
        Asked,
    ) {
        let asked: Asked = Default::default();
        let log = asked.clone();
        let service = service_fn(move |query: DnsQuery| {
            log.lock()
                .push((query.name().clone(), query.context().deadline()));
            let mut lookup =
                QueryLookup::from_rdata(query.query().clone(), RData::A(A::new(192, 0, 2, 99)));
            lookup.metadata.authoritative = true;
            lookup.metadata.authentic_data = true;
            std::future::ready(Ok(lookup))
        });
        (service, asked)
    }

    async fn catalog() -> CatalogService<Zone> {
        let store = InMemoryStore::new();
        let origin = name("local.test.");
        let soa = Record::from_rdata(
            origin.clone(),
            TimeToLive::from(3600),
            SOA::new(
                origin.clone(),
                name("admin.local.test."),
                1,
                3600,
                1800,
                604800,
                86400,
            ),
        );
        let mut zone = Zone::empty(origin.clone(), soa, ZoneType::Primary, false);
        zone.upsert(
            Record::from_rdata(
                name("www.local.test."),
                TimeToLive::from(300),
                A::new(10, 0, 0, 1),
            )
            .into_record_rdata(),
            SerialNumber::from(1),
        )
        .unwrap();
        store.upsert(origin, &[&zone]).await.unwrap();
        CatalogService::new(Catalog::new(store))
    }

    fn query(name_: &str, rd: bool) -> DnsQuery {
        DnsQuery::from(Query::query(name(name_), RecordType::A)).with_recursion_desired(rd)
    }

    #[tokio::test]
    async fn local_names_are_answered_locally() {
        let (recursor, asked) = recursor();
        let service = RecursiveFallback::new(catalog().await, recursor, Duration::from_secs(10));
        let lookup = service
            .oneshot(query("www.local.test.", true))
            .await
            .unwrap();
        assert_eq!(lookup.answer_records().count(), 1);
        assert!(lookup.metadata.authoritative);
        assert!(asked.lock().is_empty());
    }

    #[tokio::test]
    async fn other_names_are_recursed_with_a_deadline() {
        let (recursor, asked) = recursor();
        let service = RecursiveFallback::new(catalog().await, recursor, Duration::from_secs(10));
        let before = Instant::now();
        let lookup = service.oneshot(query("example.com.", true)).await.unwrap();

        assert_eq!(lookup.answer_records().count(), 1);
        // Not authoritative, whatever upstream claimed; not authenticated.
        assert!(!lookup.metadata.authoritative);
        assert!(!lookup.metadata.authentic_data);

        let asked = asked.lock();
        assert_eq!(asked.len(), 1);
        let deadline = asked[0].1.expect("the resolution has a deadline");
        assert!(deadline >= before + Duration::from_secs(10));
        assert!(deadline <= Instant::now() + Duration::from_secs(10));
    }

    #[tokio::test]
    async fn without_rd_other_names_are_refused() {
        let (recursor, asked) = recursor();
        let service = RecursiveFallback::new(catalog().await, recursor, Duration::from_secs(10));
        let lookup = service.oneshot(query("example.com.", false)).await.unwrap();
        assert_eq!(lookup.response_code(), ResponseCode::Refused);
        assert!(asked.lock().is_empty());
    }

    #[tokio::test]
    async fn recursion_errors_are_the_clients_servfail() {
        let failing = service_fn(|_: DnsQuery| {
            std::future::ready(Err::<QueryLookup, _>(LookupError::ResponseCode(
                ResponseCode::ServFail,
            )))
        });
        let service = RecursiveFallback::new(catalog().await, failing, Duration::from_secs(1));
        let error = service
            .oneshot(query("example.com.", true))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            LookupError::ResponseCode(ResponseCode::ServFail)
        ));
    }

    // -- the whole server pipeline --------------------------------------

    #[tokio::test]
    async fn server_pipeline_serves_and_recurses_by_client() {
        let (recursor, asked) = recursor();
        let mut server = ServiceBuilder::new()
            .layer(RecursionGateLayer::new(RecursionConfig::default()))
            .layer(MessageMetadataLayer::new())
            .layer(ValidateRequestLayer::new())
            .layer(ValidateLookupLayer::new())
            .layer(RecursiveFallbackLayer::new(
                recursor,
                Duration::from_secs(10),
            ))
            .service(catalog().await);

        let ask = |qname: &'static str, peer: &'static str| {
            let mut message = Message::query();
            message.metadata.id = 7;
            message.metadata.recursion_desired = true;
            message.add_query(Query::query(name(qname), RecordType::A));
            Decoded::new(message, Bytes::new()).with_peer(addr(peer))
        };

        // A local client resolves anything.
        let response = server
            .ready()
            .await
            .unwrap()
            .call(ask("example.com.", "127.0.0.1"))
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert!(response.metadata.recursion_available);
        assert!(response.metadata.recursion_desired);
        assert!(!response.metadata.authoritative);
        assert_eq!(response.metadata.id, 7);

        // A stranger gets local data, with RA off...
        let response = server
            .ready()
            .await
            .unwrap()
            .call(ask("www.local.test.", "203.0.113.9"))
            .await
            .unwrap();
        assert_eq!(response.answers.len(), 1);
        assert!(response.metadata.authoritative);
        assert!(!response.metadata.recursion_available);

        // ...but is refused everything else, and nothing is resolved for it.
        let before = asked.lock().len();
        let response = server
            .ready()
            .await
            .unwrap()
            .call(ask("example.com.", "203.0.113.9"))
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        assert!(!response.metadata.recursion_available);
        assert_eq!(asked.lock().len(), before);
    }

    #[tokio::test]
    async fn the_gate_and_fallback_report_what_they_did() {
        use crate::telemetry::{RECURSION_REQUESTS, RECURSIVE_FALLBACK, capture};
        let (_, metrics) = capture::record(async {
            let (recursor, _) = recursor();
            let mut server = ServiceBuilder::new()
                .layer(RecursionGateLayer::new(RecursionConfig::default()))
                .layer(MessageMetadataLayer::new())
                .layer(ValidateRequestLayer::new())
                .layer(ValidateLookupLayer::new())
                .layer(RecursiveFallbackLayer::new(
                    recursor,
                    Duration::from_secs(10),
                ))
                .service(catalog().await);
            for (qname, peer) in [
                ("example.com.", "127.0.0.1"),
                ("www.local.test.", "127.0.0.1"),
                ("example.com.", "203.0.113.9"),
            ] {
                let mut message = Message::query();
                message.metadata.recursion_desired = true;
                message.add_query(Query::query(name(qname), RecordType::A));
                let request = Decoded::new(message, Bytes::new()).with_peer(addr(peer));
                server.ready().await.unwrap().call(request).await.unwrap();
            }
        })
        .await;
        let requests =
            |client| metrics.counter(RECURSION_REQUESTS, &[("client", client), ("rd", "set")]);
        assert_eq!((requests("allowed"), requests("denied")), (2, 1));
        let fallback = |result| metrics.counter(RECURSIVE_FALLBACK, &[("result", result)]);
        assert_eq!(fallback("recursed"), 1);
        assert_eq!(fallback("local"), 1);
        // The stranger's RD never reached the fallback, so it was refused.
        assert_eq!(fallback("refused"), 1);

        let responses = |code: ResponseCode| {
            metrics.counter(
                crate::telemetry::SERVER_RESPONSES,
                &[("rcode", &code.to_string())],
            )
        };
        assert_eq!(responses(ResponseCode::NoError), 2);
        assert_eq!(responses(ResponseCode::Refused), 1);
    }
}
