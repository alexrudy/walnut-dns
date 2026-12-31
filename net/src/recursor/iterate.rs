//! The iterative resolution loop.
//!
//! [`Recursor`] answers a [`DnsQuery`] by starting at the closest known zone
//! cut and following referrals down to an authoritative answer. Everything it
//! talks to is a service it is given: the exchange stack (one [`ExchangeRequest`]
//! per hop), the nameserver-address lookup ([`NsLookup`]) and the delegation
//! cache.
//!
//! The loop itself is deliberately not a stack of layers: it is one algorithm
//! which *awaits* those services. See `docs/recursive-resolver.md`.

use std::net::IpAddr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ::metrics::{counter, histogram};
use futures::future::BoxFuture;
use jiff::Timestamp;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use tower::ServiceExt as _;
use tracing::{debug, trace, warn};
use walnut_proto::op::{Message, Query, ResponseCode};
use walnut_proto::rr::{Name, RData, RecordType};

use super::delegation::{Delegation, DelegationCache, NsEntry};
use crate::authority::LookupError;
use crate::client::DnsClientError;
use crate::client::exchange::ExchangeRequest;
use crate::lookup::QueryLookup;
use crate::messages::{DnsQuery, DnsRequest, DnsRequestOptions, DnsResponse, ResolveContext};
use crate::telemetry;

/// Tunables for the iteration loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecursorConfig {
    /// Most referrals followed for one resolution.
    pub max_referrals: usize,
    /// Most upstream queries one resolution may send, across all of its
    /// sub-queries (the budget is shared through the `ResolveContext`).
    pub max_queries: usize,
    /// How many of a zone's servers go in one `ExchangeRequest`. Further
    /// servers are only tried when those fail.
    pub servers_per_zone: usize,
    /// Set the DO bit on upstream queries.
    pub dnssec_ok: bool,
    /// Reveal the query name to each zone one label at a time (RFC 9156),
    /// so a server only learns the part of the name it is responsible for.
    /// This is the "relaxed" mode: a server which misbehaves for the
    /// shortened name is asked for the full name instead.
    pub qname_minimisation: bool,
    /// Most shortened queries sent for one resolution, after which the rest
    /// of the name is sent at once (RFC 9156 suggests 10).
    pub max_minimised: usize,
}

impl Default for RecursorConfig {
    fn default() -> Self {
        Self {
            max_referrals: 16,
            max_queries: 64,
            servers_per_zone: 3,
            dnssec_ok: false,
            qname_minimisation: true,
            max_minimised: 10,
        }
    }
}

/// A request to find the addresses of a nameserver which came without glue.
///
/// `parent` is the query being resolved: the answerer should build its
/// sub-queries with [`DnsQuery::child`] so that depth and budget are shared.
#[derive(Debug, Clone)]
pub struct NsLookup {
    /// The nameserver's host name.
    pub name: Name,
    /// The query whose resolution needs this address.
    pub parent: DnsQuery,
}

/// What a server's reply means for the resolution.
#[derive(Debug)]
enum Outcome {
    /// A final answer, positive or negative.
    Done(QueryLookup),
    /// Descend to a more specific zone.
    Referral(Delegation),
    /// A shortened query showed nothing new: ask the same servers about the
    /// next label.
    Continue,
    /// A shortened query got an answer which is no use (NXDOMAIN for an empty
    /// non-terminal, say): ask for the full name instead.
    Fallback(FallbackKind, String),
    /// The server was no help; try another.
    Lame(Lame, String),
}

impl Outcome {
    /// The metric label for what a server's reply meant.
    fn label(&self) -> &'static str {
        match self {
            Outcome::Done(lookup) if lookup_label(lookup) == "answer" => "answer",
            Outcome::Done(_) => "negative",
            Outcome::Referral(_) => "referral",
            Outcome::Continue => "continue",
            Outcome::Fallback(..) => "fallback",
            Outcome::Lame(Lame::Rcode, _) => "lame_rcode",
            Outcome::Lame(Lame::Unhelpful, _) => "lame_unhelpful",
            Outcome::Lame(Lame::Malformed, _) => "lame_malformed",
            Outcome::Lame(Lame::Transport, _) => "transport_error",
        }
    }
}

/// Why a server was no help.
#[derive(Debug, Clone, Copy)]
enum Lame {
    /// It said SERVFAIL, REFUSED or the like.
    Rcode,
    /// It answered, with nothing we could use.
    Unhelpful,
    /// Its answer could not be understood.
    Malformed,
    /// We never got an answer.
    Transport,
}

impl Lame {
    fn label(self) -> &'static str {
        match self {
            Lame::Rcode => "rcode",
            Lame::Unhelpful => "unhelpful",
            Lame::Malformed => "malformed",
            Lame::Transport => "transport",
        }
    }
}

/// Why a shortened query is not to be believed.
#[derive(Debug, Clone, Copy)]
enum FallbackKind {
    Nxdomain,
    Unexpected,
}

impl FallbackKind {
    fn label(self) -> &'static str {
        match self {
            FallbackKind::Nxdomain => "fallback_nxdomain",
            FallbackKind::Unexpected => "fallback_unexpected",
        }
    }
}

/// Why a resolution gave up.
#[derive(Debug, Clone, Copy)]
enum Failure {
    Deadline,
    Budget,
    Referrals,
    NoServers,
    Unreachable,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Failure::Deadline => "deadline",
            Failure::Budget => "budget",
            Failure::Referrals => "referrals",
            Failure::NoServers => "no_servers",
            Failure::Unreachable => "unreachable",
        }
    }
}

/// What one resolution cost.
#[derive(Debug, Default)]
struct Tally {
    queries: usize,
    referrals: usize,
}

/// The metric label for a finished lookup.
fn lookup_label(lookup: &QueryLookup) -> &'static str {
    if lookup.is_nxdomain() {
        "nxdomain"
    } else if lookup.answer_records().next().is_some() {
        "answer"
    } else {
        "nodata"
    }
}

/// An iterative DNS resolver.
///
/// * `X`: the exchange stack, a `Service<ExchangeRequest>` yielding a
///   [`DnsResponse`]. Wrap it in `Retry`, `CaseRandomization`, `Bailiwick`,
///   `ResponseValidation` and `EdnsRequest` for real use.
/// * `N`: resolves the addresses of nameservers without glue.
/// * `D`: the delegation cache.
pub struct Recursor<X, N, D: ?Sized> {
    exchange: X,
    ns_addr: N,
    delegations: Arc<D>,
    roots: Arc<Delegation>,
    config: Arc<RecursorConfig>,
}

impl<X: Clone, N: Clone, D: ?Sized> Clone for Recursor<X, N, D> {
    fn clone(&self) -> Self {
        Self {
            exchange: self.exchange.clone(),
            ns_addr: self.ns_addr.clone(),
            delegations: self.delegations.clone(),
            roots: self.roots.clone(),
            config: self.config.clone(),
        }
    }
}

impl<X, N, D: ?Sized> Recursor<X, N, D> {
    /// Build a recursor. `roots` is where resolution starts when the cache
    /// knows nothing better.
    pub fn new(
        exchange: X,
        ns_addr: N,
        delegations: Arc<D>,
        roots: Delegation,
        config: RecursorConfig,
    ) -> Self {
        Self {
            exchange,
            ns_addr,
            delegations,
            roots: Arc::new(roots),
            config: Arc::new(config),
        }
    }
}

fn servfail() -> LookupError {
    LookupError::ResponseCode(ResponseCode::ServFail)
}

impl<X, N, D> tower::Service<DnsQuery> for Recursor<X, N, D>
where
    X: tower::Service<ExchangeRequest, Response = DnsResponse, Error = DnsClientError>
        + Clone
        + Send
        + 'static,
    X::Future: Send + 'static,
    N: tower::Service<NsLookup, Response = Vec<IpAddr>, Error = LookupError>
        + Clone
        + Send
        + 'static,
    N::Future: Send + 'static,
    D: DelegationCache + ?Sized + 'static,
{
    type Response = QueryLookup;
    type Error = LookupError;
    type Future = BoxFuture<'static, Result<QueryLookup, LookupError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, query: DnsQuery) -> Self::Future {
        Box::pin(self.clone().resolve(query))
    }
}

impl<X, N, D> Recursor<X, N, D>
where
    X: tower::Service<ExchangeRequest, Response = DnsResponse, Error = DnsClientError>
        + Send
        + 'static,
    X::Future: Send + 'static,
    N: tower::Service<NsLookup, Response = Vec<IpAddr>, Error = LookupError> + Send + 'static,
    N::Future: Send + 'static,
    D: DelegationCache + ?Sized + 'static,
{
    /// Resolve `query`, reporting how it went.
    #[tracing::instrument(
        name = "resolve",
        skip_all,
        fields(dns.label = %query.name(), dns.type = %query.query_type())
    )]
    async fn resolve(mut self, query: DnsQuery) -> Result<QueryLookup, LookupError> {
        let started = Instant::now();
        let mut tally = Tally::default();
        let result = self.iterate(&query, &mut tally).await;
        let elapsed = started.elapsed();

        let label = match &result {
            Ok(lookup) => lookup_label(lookup),
            Err(_) => "servfail",
        };
        counter!(telemetry::RESOLUTIONS, "result" => label).increment(1);
        histogram!(telemetry::RESOLUTION_SECONDS).record(elapsed.as_secs_f64());
        histogram!(telemetry::RESOLUTION_QUERIES).record(tally.queries as f64);
        histogram!(telemetry::RESOLUTION_REFERRALS).record(tally.referrals as f64);
        match &result {
            Ok(_) => debug!(
                result = label,
                queries = tally.queries,
                referrals = tally.referrals,
                elapsed_ms = elapsed.as_millis() as u64,
                "resolved"
            ),
            Err(failure) => {
                counter!(telemetry::RESOLUTION_FAILURES, "reason" => failure.label()).increment(1);
                debug!(
                    reason = failure.label(),
                    queries = tally.queries,
                    referrals = tally.referrals,
                    elapsed_ms = elapsed.as_millis() as u64,
                    "resolution failed"
                );
            }
        }
        result.map_err(|_| servfail())
    }

    async fn iterate(
        &mut self,
        query: &DnsQuery,
        tally: &mut Tally,
    ) -> Result<QueryLookup, Failure> {
        let ctx = query.context().clone();

        let mut delegation = match self
            .delegations
            .closest(query.name(), Timestamp::now())
            .await
        {
            Ok(found) => {
                let result = if found.is_some() { "hit" } else { "miss" };
                counter!(telemetry::CACHE_LOOKUPS, "cache" => "delegation", "result" => result)
                    .increment(1);
                found.unwrap_or_else(|| (*self.roots).clone())
            }
            Err(error) => {
                counter!(telemetry::CACHE_LOOKUPS, "cache" => "delegation", "result" => "error")
                    .increment(1);
                warn!(%error, "delegation cache failed, starting from the roots");
                (*self.roots).clone()
            }
        };
        let from = if delegation.zone.is_root() {
            "roots"
        } else {
            "cache"
        };
        counter!(telemetry::RESOLUTION_START, "from" => from).increment(1);
        trace!(dns.zone = %delegation.zone, from, "starting resolution");

        let qname = query.name().clone();
        let qlabels = usize::from(qname.num_labels());
        let mut minimising = self.config.qname_minimisation;
        let mut minimised = 0;
        let mut cutoff_reported = false;
        // How many labels of the name the servers of this zone get to see next.
        let mut reveal = usize::from(delegation.zone.num_labels()) + 1;
        loop {
            if ctx.expired() {
                return Err(Failure::Deadline);
            }

            let now = Timestamp::now();
            let mut addrs = delegation.addrs(now);
            if addrs.is_empty() {
                addrs = self.lookup_ns_addrs(&mut delegation, query, now).await;
            }
            if addrs.is_empty() {
                debug!(dns.zone = %delegation.zone, "no reachable nameservers");
                return Err(Failure::NoServers);
            }
            addrs.shuffle(&mut rand::rng());

            // Either the whole question, or just enough of the name to find
            // the next zone cut.
            let wants_shortening = minimising && reveal < qlabels;
            if wants_shortening && minimised >= self.config.max_minimised && !cutoff_reported {
                cutoff_reported = true;
                counter!(telemetry::MINIMISATION, "event" => "cutoff").increment(1);
            }
            let shortened = wants_shortening && minimised < self.config.max_minimised;
            let asked = if shortened {
                counter!(telemetry::MINIMISATION, "event" => "shortened").increment(1);
                Query::query(qname.trim_to(reveal), RecordType::NS)
            } else {
                query.query().clone()
            };

            let mut next = None;
            let mut step = None;
            for servers in addrs.chunks(self.config.servers_per_zone.max(1)) {
                if ctx.expired() {
                    return Err(Failure::Deadline);
                }
                if ctx.charge() >= self.config.max_queries {
                    return Err(Failure::Budget);
                }
                tally.queries += 1;

                let request =
                    exchange_request(&asked, &delegation.zone, servers, &self.config, &ctx);
                let outcome = match self.exchange.ready().await {
                    Ok(exchange) => match exchange.call(request).await {
                        Ok(response) if shortened => {
                            classify_shortened(&delegation.zone, asked.name(), response, now)
                        }
                        Ok(response) => classify(&delegation.zone, query.query(), response, now),
                        Err(error) => Outcome::Lame(Lame::Transport, error.to_string()),
                    },
                    Err(error) => Outcome::Lame(Lame::Transport, error.to_string()),
                };
                counter!(telemetry::UPSTREAM_REPLIES, "outcome" => outcome.label()).increment(1);

                match outcome {
                    Outcome::Done(lookup) => return Ok(lookup),
                    Outcome::Referral(referral) => {
                        next = Some(referral);
                        break;
                    }
                    Outcome::Continue | Outcome::Fallback(..) => {
                        step = Some(outcome);
                        break;
                    }
                    Outcome::Lame(kind, reason) => {
                        debug!(
                            dns.zone = %delegation.zone,
                            dns.servers = ?servers,
                            kind = kind.label(),
                            reason,
                            "server did not help"
                        );
                    }
                }
            }

            if let Some(referral) = next {
                tally.referrals += 1;
                if tally.referrals > self.config.max_referrals {
                    return Err(Failure::Referrals);
                }
                trace!(from = %delegation.zone, to = %referral.zone, "following referral");
                if shortened {
                    minimised += 1;
                }
                if let Err(error) = self.delegations.insert(&referral, now).await {
                    warn!(%error, "could not cache delegation");
                }
                reveal = usize::from(referral.zone.num_labels()) + 1;
                delegation = referral;
                continue;
            }

            match step {
                Some(Outcome::Continue) => {
                    counter!(telemetry::MINIMISATION, "event" => "continue").increment(1);
                    minimised += 1;
                    reveal += 1;
                }
                // Every server failed the shortened query, or one gave an
                // answer which cannot be trusted to mean what it says: the
                // full name is the only way to find out. It costs privacy for
                // the rest of this resolution, not correctness.
                Some(Outcome::Fallback(kind, reason)) => {
                    counter!(telemetry::MINIMISATION, "event" => kind.label()).increment(1);
                    debug!(dns.zone = %delegation.zone, reason, "asking for the full name");
                    minimising = false;
                }
                _ if shortened => {
                    counter!(telemetry::MINIMISATION, "event" => "fallback_failed").increment(1);
                    debug!(
                        dns.zone = %delegation.zone,
                        "shortened query failed, asking for the full name"
                    );
                    minimising = false;
                }
                _ => return Err(Failure::Unreachable),
            }
        }
    }

    /// Find addresses for nameservers which have none. Names inside the zone
    /// being delegated cannot be looked up without already knowing the zone's
    /// servers, so they are skipped. The results are kept on `delegation`.
    async fn lookup_ns_addrs(
        &mut self,
        delegation: &mut Delegation,
        query: &DnsQuery,
        now: Timestamp,
    ) -> Vec<IpAddr> {
        let wanted = self.config.servers_per_zone.max(1);
        let mut found = Vec::new();
        let zone = delegation.zone.clone();
        let expires = delegation.expires;

        for server in delegation.servers.iter_mut() {
            if found.len() >= wanted {
                break;
            }
            if server.live_addrs(now).next().is_some() {
                continue;
            }
            if zone.zone_of(&server.name) {
                counter!(telemetry::NS_ADDR, "result" => "skipped_in_zone").increment(1);
                continue;
            }
            let lookup = NsLookup {
                name: server.name.clone(),
                parent: query.clone(),
            };
            let result = match self.ns_addr.ready().await {
                Ok(ns_addr) => ns_addr.call(lookup).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(addrs) => {
                    let label = if addrs.is_empty() { "empty" } else { "found" };
                    counter!(telemetry::NS_ADDR, "result" => label).increment(1);
                    server.addrs.extend(addrs.iter().map(|a| (*a, expires)));
                    found.extend(addrs);
                }
                Err(error) => {
                    counter!(telemetry::NS_ADDR, "result" => "error").increment(1);
                    debug!(dns.ns = %server.name, %error, "could not resolve nameserver");
                }
            }
        }
        found
    }
}

/// The request for one hop: recursion is not desired, we are the recursor.
fn exchange_request(
    query: &Query,
    zone: &Name,
    servers: &[IpAddr],
    config: &RecursorConfig,
    context: &ResolveContext,
) -> ExchangeRequest {
    let mut message = Message::query();
    message.metadata.id = rand::random();
    message.metadata.recursion_desired = false;
    message.add_query(query.clone());

    let options = DnsRequestOptions {
        use_edns: true,
        edns_set_dnssec_ok: config.dnssec_ok,
        recursion_desired: false,
        case_randomization: true,
        ..Default::default()
    };
    ExchangeRequest::new(DnsRequest::new(message, options), servers.to_vec())
        .with_zone(zone.clone())
        .with_deadline(context.deadline())
}

/// Decide what a reply from a server for `zone` means.
fn classify(zone: &Name, query: &Query, response: DnsResponse, now: Timestamp) -> Outcome {
    let code = response.response_code;
    if !matches!(code, ResponseCode::NoError | ResponseCode::NXDomain) {
        return Outcome::Lame(Lame::Rcode, format!("response code {code}"));
    }

    if code == ResponseCode::NoError {
        if !response.answers.is_empty() {
            return done(query, response);
        }
        if let Some(referral) = referral(zone, query.name(), &response, now) {
            return Outcome::Referral(referral);
        }
    }

    // A negative answer must say who vouches for it.
    if response.authoritative || response.negative_ttl().is_some() {
        return done(query, response);
    }
    Outcome::Lame(
        Lame::Unhelpful,
        "neither an answer, a referral nor an authoritative negative".into(),
    )
}

/// Decide what a reply to a shortened (NS) query for `asked` means.
///
/// Only a referral moves us down. A reply which shows `asked` is not a zone
/// cut (an authoritative NODATA, or an NS set from the zone we already asked)
/// lets us continue with the next label. Anything else is not to be relied on.
fn classify_shortened(zone: &Name, asked: &Name, response: DnsResponse, now: Timestamp) -> Outcome {
    match response.response_code {
        ResponseCode::NoError => {}
        // RFC 8020 says nothing exists below an NXDOMAIN, but plenty of
        // servers send one for an empty non-terminal.
        ResponseCode::NXDomain => {
            return Outcome::Fallback(
                FallbackKind::Nxdomain,
                "NXDOMAIN for a shortened name".into(),
            );
        }
        code => return Outcome::Lame(Lame::Rcode, format!("response code {code}")),
    }

    if response.answers.is_empty() {
        if let Some(referral) = referral(zone, asked, &response, now) {
            return Outcome::Referral(referral);
        }
        return if response.authoritative || response.negative_ttl().is_some() {
            Outcome::Continue
        } else {
            Outcome::Lame(
                Lame::Unhelpful,
                "neither a referral nor an authoritative negative".into(),
            )
        };
    }

    if response
        .answers
        .iter()
        .any(|r| r.record_type() == RecordType::NS)
    {
        // The same servers are authoritative for a child zone too.
        Outcome::Continue
    } else {
        Outcome::Fallback(
            FallbackKind::Unexpected,
            "unexpected answer to a shortened query".into(),
        )
    }
}

fn done(query: &Query, response: DnsResponse) -> Outcome {
    match QueryLookup::try_from(response) {
        Ok(mut lookup) => {
            // Report the name as asked, not as it came back (0x20).
            lookup.query = query.clone();
            Outcome::Done(lookup)
        }
        Err(error) => Outcome::Lame(Lame::Malformed, error.to_string()),
    }
}

/// A referral is an NS set in the authority section for a zone which is
/// strictly below the one we asked, and encloses the name we want.
fn referral(zone: &Name, qname: &Name, response: &Message, now: Timestamp) -> Option<Delegation> {
    if response
        .authorities
        .iter()
        .any(|r| r.record_type() == RecordType::SOA)
    {
        return None;
    }

    let cut = response.authorities.iter().find_map(|r| match r.rdata() {
        RData::NS(_) if r.name() != zone && zone.zone_of(r.name()) && r.name().zone_of(qname) => {
            Some(r.name().clone())
        }
        _ => None,
    })?;

    let mut min_ttl = Duration::MAX;
    let mut servers: Vec<NsEntry> = Vec::new();
    for record in &response.authorities {
        let RData::NS(ns) = record.rdata() else {
            continue;
        };
        if record.name() != &cut {
            continue;
        }
        min_ttl = min_ttl.min(record.ttl().into());
        let addrs = response
            .additionals
            .iter()
            .filter(|g| g.name() == &ns.0)
            .filter_map(|g| {
                let addr = match g.rdata() {
                    RData::A(a) => IpAddr::from(a.0),
                    RData::AAAA(a) => IpAddr::from(a.0),
                    _ => return None,
                };
                Some((addr, now + Duration::from(g.ttl())))
            })
            .collect();
        servers.push(NsEntry {
            name: ns.0.clone(),
            addrs,
        });
    }

    Some(Delegation::new(cut, servers, now + min_ttl))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::recursor::delegation::DelegationConfig;
    use crate::recursor::delegation::{MemoryDelegationCache, RootHints};
    use parking_lot::Mutex;
    use tower::service_fn;
    use walnut_proto::op::MessageType;
    use walnut_proto::rr::rdata::{A, CNAME, NS, SOA};
    use walnut_proto::rr::{Record, TimeToLive};

    pub(crate) fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    pub(crate) fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    pub(crate) fn ttl() -> TimeToLive {
        TimeToLive::from_secs(300)
    }

    /// What a fake server says to a query.
    pub(crate) enum Reply {
        /// No reply at all.
        Silent,
        Message(Box<dyn FnOnce(&mut Message)>),
    }

    pub(crate) fn reply(f: impl FnOnce(&mut Message) + 'static) -> Reply {
        Reply::Message(Box::new(f))
    }

    pub(crate) fn referral_to(zone: &str, servers: &[(&str, Option<&str>)]) -> Reply {
        let zone = zone.to_string();
        let servers: Vec<_> = servers
            .iter()
            .map(|(n, a)| (n.to_string(), a.map(str::to_string)))
            .collect();
        reply(move |m| {
            for (ns, addr) in &servers {
                m.add_authority(Record::from_rdata(
                    name(&zone),
                    ttl(),
                    RData::NS(NS(name(ns))),
                ));
                if let Some(addr) = addr {
                    let IpAddr::V4(v4) = ip(addr) else { panic!() };
                    m.add_additional(Record::from_rdata(name(ns), ttl(), RData::A(A(v4))));
                }
            }
        })
    }

    pub(crate) fn answer_a(owner: &str, addr: &str) -> Reply {
        let (owner, addr) = (owner.to_string(), addr.to_string());
        reply(move |m| {
            m.metadata.authoritative = true;
            let IpAddr::V4(v4) = ip(&addr) else { panic!() };
            m.add_answer(Record::from_rdata(name(&owner), ttl(), RData::A(A(v4))));
        })
    }

    pub(crate) fn nxdomain(zone: &str) -> Reply {
        let zone = zone.to_string();
        reply(move |m| {
            m.metadata.authoritative = true;
            m.metadata.response_code = ResponseCode::NXDomain;
            let (mname, rname) = if zone == "." {
                ("ns.root.test.".to_string(), "admin.root.test.".to_string())
            } else {
                (format!("ns.{zone}"), format!("admin.{zone}"))
            };
            m.add_authority(Record::from_rdata(
                name(&zone),
                ttl(),
                RData::SOA(SOA::new(
                    name(&mname),
                    name(&rname),
                    1,
                    3600,
                    600,
                    86400,
                    300,
                )),
            ));
        })
    }

    pub(crate) fn refused() -> Reply {
        reply(|m| m.metadata.response_code = ResponseCode::Refused)
    }

    pub(crate) type Asked = Arc<Mutex<Vec<IpAddr>>>;

    /// An exchange stack backed by a function from (server, query) to a reply.
    pub(crate) fn network(
        handler: impl Fn(IpAddr, &Query) -> Reply + Clone + Send + 'static,
    ) -> (
        impl tower::Service<
            ExchangeRequest,
            Response = DnsResponse,
            Error = DnsClientError,
            Future = impl Future<Output = Result<DnsResponse, DnsClientError>> + Send,
        > + Clone,
        Asked,
    ) {
        let asked: Asked = Default::default();
        let log = asked.clone();
        let service = service_fn(move |request: ExchangeRequest| {
            let handler = handler.clone();
            let log = log.clone();
            async move {
                let query = request.request.queries[0].clone();
                let mut result = Err(DnsClientError::Timeout);
                for server in &request.servers {
                    log.lock().push(*server);
                    match handler(*server, &query) {
                        Reply::Silent => continue,
                        Reply::Message(f) => {
                            let mut message = Message::query();
                            message.metadata.id = request.request.metadata.id;
                            message.metadata.message_type = MessageType::Response;
                            message.add_query(query.clone());
                            f(&mut message);
                            result = Ok(DnsResponse::from_message(message).unwrap());
                            // Lame answers fall through to the next server, like the Dispatcher.
                            if message_is_usable(result.as_ref().unwrap()) {
                                break;
                            }
                        }
                    }
                }
                result
            }
        });
        (service, asked)
    }

    fn message_is_usable(response: &DnsResponse) -> bool {
        !matches!(
            response.response_code,
            ResponseCode::Refused | ResponseCode::ServFail
        )
    }

    pub(crate) fn no_ns_addr() -> impl tower::Service<
        NsLookup,
        Response = Vec<IpAddr>,
        Error = LookupError,
        Future = impl Future<Output = Result<Vec<IpAddr>, LookupError>> + Send,
    > + Clone {
        service_fn(|lookup: NsLookup| async move {
            panic!("unexpected nameserver lookup for {}", lookup.name)
        })
    }

    pub(crate) fn roots(addr: &str) -> Delegation {
        RootHints::new(vec![(name("a.root-servers.net."), vec![ip(addr)])])
            .delegation(&DelegationConfig::default(), Timestamp::now())
    }

    pub(crate) fn cache() -> Arc<MemoryDelegationCache> {
        Arc::new(MemoryDelegationCache::default())
    }

    pub(crate) fn config() -> RecursorConfig {
        RecursorConfig {
            servers_per_zone: 1,
            qname_minimisation: false,
            ..Default::default()
        }
    }

    fn minimising() -> RecursorConfig {
        RecursorConfig {
            qname_minimisation: true,
            ..config()
        }
    }

    /// What was asked of whom, as `server type name`.
    type Questions = Arc<Mutex<Vec<String>>>;

    fn recording(
        questions: &Questions,
        handler: impl Fn(IpAddr, &Query) -> Reply + Clone + Send + 'static,
    ) -> impl Fn(IpAddr, &Query) -> Reply + Clone + Send + 'static {
        let log = questions.clone();
        move |server, query| {
            log.lock().push(format!(
                "{server} {} {}",
                query.query_type(),
                query.name().to_lowercase()
            ));
            handler(server, query)
        }
    }

    pub(crate) fn lookup(name_: &str) -> DnsQuery {
        DnsQuery::from(Query::query(name(name_), RecordType::A))
    }

    fn servfail_error(error: LookupError) -> bool {
        matches!(error, LookupError::ResponseCode(ResponseCode::ServFail))
    }

    const ROOT: &str = "10.0.0.1";
    const COM: &str = "10.0.1.1";
    const EXAMPLE: &str = "10.0.2.1";

    /// root -> com -> example.com, all with glue.
    fn three_level(server: IpAddr, query: &Query) -> Reply {
        let qname = query.name().to_lowercase().to_string();
        match (server.to_string().as_str(), qname.as_str()) {
            (ROOT, _) => referral_to("com.", &[("a.gtld.net.", Some(COM))]),
            (COM, _) => referral_to("example.com.", &[("ns1.example.com.", Some(EXAMPLE))]),
            (EXAMPLE, "www.example.com.") => answer_a("www.example.com.", "192.0.2.80"),
            (EXAMPLE, _) => nxdomain("example.com."),
            _ => Reply::Silent,
        }
    }

    #[tokio::test]
    async fn follows_referrals_to_an_answer() {
        let (net, asked) = network(three_level);
        let delegations = cache();
        let mut recursor = Recursor::new(
            net,
            no_ns_addr(),
            delegations.clone(),
            roots(ROOT),
            config(),
        );

        let result = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
        assert_eq!(result.query().name(), &name("www.example.com."));
        assert_eq!(*asked.lock(), [ip(ROOT), ip(COM), ip(EXAMPLE)]);

        // The cuts are remembered: the next lookup goes straight to example.com.
        asked.lock().clear();
        tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(*asked.lock(), [ip(EXAMPLE)]);

        // And a sibling name starts at example.com too.
        asked.lock().clear();
        let nx = tower::Service::call(&mut recursor, lookup("nope.example.com."))
            .await
            .unwrap();
        assert!(nx.is_nxdomain());
        assert_eq!(*asked.lock(), [ip(EXAMPLE)]);
    }

    #[tokio::test]
    async fn glueless_delegation_resolves_the_nameserver() {
        let (net, asked) = network(|server, query| match server.to_string().as_str() {
            ROOT => referral_to("example.com.", &[("ns.hosting.net.", None)]),
            "10.9.9.9" => answer_a(&query.name().to_string(), "192.0.2.1"),
            _ => Reply::Silent,
        });
        let ns_addr = service_fn(|lookup: NsLookup| async move {
            assert_eq!(lookup.name, name("ns.hosting.net."));
            Ok(vec![ip("10.9.9.9")])
        });
        let mut recursor = Recursor::new(net, ns_addr, cache(), roots(ROOT), config());

        let result = tower::Service::call(&mut recursor, lookup("example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
        assert_eq!(*asked.lock(), [ip(ROOT), ip("10.9.9.9")]);
    }

    #[tokio::test]
    async fn in_zone_nameserver_without_glue_is_not_looked_up() {
        let (net, _) = network(|server, _| match server.to_string().as_str() {
            ROOT => referral_to("example.com.", &[("ns1.example.com.", None)]),
            _ => Reply::Silent,
        });
        // no_ns_addr panics if it is asked.
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let error = tower::Service::call(&mut recursor, lookup("example.com."))
            .await
            .unwrap_err();
        assert!(servfail_error(error));
    }

    #[tokio::test]
    async fn referral_loop_ends_in_servfail() {
        // The "child" refers back to the root's own zone, which is no progress.
        let (net, asked) = network(|_, _| referral_to(".", &[("a.root-servers.net.", Some(ROOT))]));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let error = tower::Service::call(&mut recursor, lookup("example.com."))
            .await
            .unwrap_err();
        assert!(servfail_error(error));
        assert_eq!(asked.lock().len(), 1);
    }

    #[tokio::test]
    async fn referral_cannot_go_sideways() {
        // A server for `com.` cannot refer us to an unrelated zone.
        let (net, _) = network(|server, _| match server.to_string().as_str() {
            ROOT => referral_to("com.", &[("a.gtld.net.", Some(COM))]),
            COM => referral_to("example.org.", &[("ns.example.org.", Some(EXAMPLE))]),
            _ => answer_a("example.com.", "192.0.2.1"),
        });
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let error = tower::Service::call(&mut recursor, lookup("example.com."))
            .await
            .unwrap_err();
        assert!(servfail_error(error));
    }

    #[tokio::test]
    async fn lame_server_falls_over_to_the_next() {
        let hints = RootHints::new(vec![
            (name("a.root-servers.net."), vec![ip("10.0.0.1")]),
            (name("b.root-servers.net."), vec![ip("10.0.0.2")]),
        ]);
        let roots = hints.delegation(&DelegationConfig::default(), Timestamp::now());
        let (net, asked) = network(|server, query| match server.to_string().as_str() {
            "10.0.0.1" => refused(),
            _ => answer_a(&query.name().to_string(), "192.0.2.1"),
        });
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots, config());
        let result = tower::Service::call(&mut recursor, lookup("example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
        assert!(asked.lock().contains(&ip("10.0.0.2")));
    }

    #[tokio::test]
    async fn all_servers_failing_is_servfail() {
        let (net, _) = network(|_, _| Reply::Silent);
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let error = tower::Service::call(&mut recursor, lookup("example.com."))
            .await
            .unwrap_err();
        assert!(servfail_error(error));
    }

    #[tokio::test]
    async fn nxdomain_is_a_result_not_an_error() {
        let (net, _) = network(|_, _| nxdomain("."));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let result = tower::Service::call(&mut recursor, lookup("nope.invalid."))
            .await
            .unwrap();
        assert!(result.is_nxdomain());
        assert!(result.negative_ttl().is_some());
    }

    #[tokio::test]
    async fn cname_answers_are_returned_for_the_cname_layer() {
        let (net, _) = network(|_, _| {
            reply(|m| {
                m.metadata.authoritative = true;
                m.add_answer(Record::from_rdata(
                    name("www.example.com."),
                    ttl(),
                    RData::CNAME(CNAME(name("web.example.net."))),
                ));
            })
        });
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let result = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert!(matches!(
            result.answer_records().next().unwrap().rdata(),
            RData::CNAME(_)
        ));
    }

    #[tokio::test]
    async fn query_budget_is_enforced() {
        let (net, asked) = network(three_level);
        let config = RecursorConfig {
            max_queries: 2,
            ..config()
        };
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config);
        let error = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap_err();
        assert!(servfail_error(error));
        assert_eq!(asked.lock().len(), 2);
    }

    #[tokio::test]
    async fn referral_limit_is_enforced() {
        let (net, _) = network(three_level);
        let config = RecursorConfig {
            max_referrals: 1,
            ..config()
        };
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config);
        let error = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap_err();
        assert!(servfail_error(error));
    }

    #[tokio::test]
    async fn expired_deadline_stops_resolution() {
        let (net, asked) = network(three_level);
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let context = crate::messages::ResolveContext::with_deadline(std::time::Instant::now());
        let error = tower::Service::call(
            &mut recursor,
            lookup("www.example.com.").with_context(context),
        )
        .await
        .unwrap_err();
        assert!(servfail_error(error));
        assert!(asked.lock().is_empty());
    }

    #[tokio::test]
    async fn requests_are_iterative_and_name_the_zone() {
        #[allow(clippy::type_complexity)]
        let seen: Arc<Mutex<Vec<(Option<Name>, bool, bool)>>> = Default::default();
        let log = seen.clone();
        let net = service_fn(move |request: ExchangeRequest| {
            let log = log.clone();
            async move {
                log.lock().push((
                    request.zone.clone(),
                    request.request.metadata.recursion_desired,
                    request.request.options().use_edns,
                ));
                Err::<DnsResponse, _>(DnsClientError::Timeout)
            }
        });
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let _ = tower::Service::call(&mut recursor, lookup("example.com.")).await;
        assert_eq!(*seen.lock(), [(Some(Name::root()), false, true)]);
    }

    #[tokio::test]
    async fn the_resolution_deadline_reaches_the_exchange() {
        let seen: Arc<Mutex<Vec<Option<std::time::Instant>>>> = Default::default();
        let log = seen.clone();
        let net = service_fn(move |request: ExchangeRequest| {
            let log = log.clone();
            async move {
                log.lock().push(request.deadline);
                Err::<DnsResponse, _>(DnsClientError::Timeout)
            }
        });
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let context = crate::messages::ResolveContext::with_deadline(deadline);
        let _ =
            tower::Service::call(&mut recursor, lookup("example.com.").with_context(context)).await;
        assert_eq!(*seen.lock(), [Some(deadline)]);
    }

    #[tokio::test]
    async fn minimisation_reveals_one_label_per_zone() {
        let questions: Questions = Default::default();
        let (net, _) = network(recording(&questions, three_level));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());

        let result = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
        // Root learns only "com", the com servers only "example.com", and
        // only the zone's own server sees the whole name.
        assert_eq!(
            *questions.lock(),
            [
                "10.0.0.1 NS com.",
                "10.0.1.1 NS example.com.",
                "10.0.2.1 A www.example.com.",
            ]
        );
    }

    #[tokio::test]
    async fn without_minimisation_everyone_sees_the_name() {
        let questions: Questions = Default::default();
        let (net, _) = network(recording(&questions, three_level));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
        tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(
            *questions.lock(),
            [
                "10.0.0.1 A www.example.com.",
                "10.0.1.1 A www.example.com.",
                "10.0.2.1 A www.example.com.",
            ]
        );
    }

    /// One server for a zone and its children: no referrals to follow.
    fn cohosted(server: IpAddr, query: &Query) -> Reply {
        assert_eq!(server.to_string(), ROOT);
        let qname = query.name().to_lowercase().to_string();
        match (qname.as_str(), query.query_type()) {
            // `com.` is an empty non-terminal here.
            ("com.", RecordType::NS) => nxdomain_nodata("."),
            // `example.com.` is a zone served from the same place.
            ("example.com.", RecordType::NS) => reply(|m| {
                m.metadata.authoritative = true;
                m.add_answer(Record::from_rdata(
                    name("example.com."),
                    ttl(),
                    RData::NS(NS(name("ns.example.com."))),
                ));
            }),
            ("www.example.com.", RecordType::A) => answer_a("www.example.com.", "192.0.2.80"),
            _ => Reply::Silent,
        }
    }

    fn nxdomain_nodata(zone: &str) -> Reply {
        let zone = zone.to_string();
        reply(move |m| {
            m.metadata.authoritative = true;
            m.add_authority(Record::from_rdata(
                name(&zone),
                ttl(),
                RData::SOA(SOA::new(
                    name("ns.root.test."),
                    name("admin.root.test."),
                    1,
                    3600,
                    600,
                    86400,
                    300,
                )),
            ));
        })
    }

    #[tokio::test]
    async fn minimisation_walks_down_through_the_same_servers() {
        let questions: Questions = Default::default();
        let (net, _) = network(recording(&questions, cohosted));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());
        let result = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
        assert_eq!(
            *questions.lock(),
            [
                "10.0.0.1 NS com.",
                "10.0.0.1 NS example.com.",
                "10.0.0.1 A www.example.com.",
            ]
        );
    }

    #[tokio::test]
    async fn a_server_which_breaks_on_short_names_is_asked_the_full_name() {
        // NXDOMAIN for `com.` is wrong (it has children), but common.
        let questions: Questions = Default::default();
        let (net, _) = network(recording(&questions, |_, query| {
            if query.name().num_labels() < 3 {
                nxdomain(".")
            } else {
                answer_a("www.example.com.", "192.0.2.80")
            }
        }));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());
        let result = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
        assert!(!result.is_nxdomain());
        assert_eq!(
            *questions.lock(),
            ["10.0.0.1 NS com.", "10.0.0.1 A www.example.com."]
        );
    }

    #[tokio::test]
    async fn a_silent_server_gets_one_more_try_with_the_full_name() {
        let questions: Questions = Default::default();
        let (net, _) = network(recording(&questions, |_, query| {
            if query.query_type() == RecordType::NS {
                Reply::Silent
            } else {
                answer_a("www.example.com.", "192.0.2.80")
            }
        }));
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());
        let result = tower::Service::call(&mut recursor, lookup("www.example.com."))
            .await
            .unwrap();
        assert_eq!(result.answer_records().count(), 1);
    }

    #[tokio::test]
    async fn a_genuine_nxdomain_for_the_full_name_still_ends_the_resolution() {
        let (net, _) = network(|server, query| {
            match (
                server.to_string().as_str(),
                query.name().to_lowercase().to_string().as_str(),
            ) {
                (ROOT, "com.") => referral_to("com.", &[("a.gtld.net.", Some(COM))]),
                (COM, "example.com.") => {
                    referral_to("example.com.", &[("ns1.example.com.", Some(EXAMPLE))])
                }
                (EXAMPLE, _) => nxdomain("example.com."),
                _ => Reply::Silent,
            }
        });
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());
        let result = tower::Service::call(&mut recursor, lookup("nope.example.com."))
            .await
            .unwrap();
        assert!(result.is_nxdomain());
    }

    #[tokio::test]
    async fn long_names_stop_being_minimised() {
        let questions: Questions = Default::default();
        let (net, _) = network(recording(&questions, |_, query| {
            if query.query_type() == RecordType::NS {
                nxdomain_nodata(".")
            } else {
                answer_a("a.b.c.d.e.f.example.com.", "192.0.2.1")
            }
        }));
        let config = RecursorConfig {
            max_minimised: 2,
            ..minimising()
        };
        let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config);
        tower::Service::call(&mut recursor, lookup("a.b.c.d.e.f.example.com."))
            .await
            .unwrap();
        // Two shortened queries, then the whole name.
        assert_eq!(
            *questions.lock(),
            [
                "10.0.0.1 NS com.",
                "10.0.0.1 NS example.com.",
                "10.0.0.1 A a.b.c.d.e.f.example.com.",
            ]
        );
    }

    #[tokio::test]
    async fn a_resolution_reports_its_cost() {
        use crate::telemetry::*;
        let (_, metrics) = capture::record(async {
            let (net, _) = network(three_level);
            let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());
            tower::Service::call(&mut recursor, lookup("www.example.com."))
                .await
                .unwrap();
            // Again: the cuts are cached, so it starts lower and is cheaper.
            tower::Service::call(&mut recursor, lookup("www.example.com."))
                .await
                .unwrap();
        })
        .await;

        assert_eq!(metrics.counter(RESOLUTIONS, &[("result", "answer")]), 2);
        assert_eq!(metrics.histogram(RESOLUTION_QUERIES, &[]), [3.0, 1.0]);
        assert_eq!(metrics.histogram(RESOLUTION_REFERRALS, &[]), [2.0, 0.0]);
        assert_eq!(metrics.histogram(RESOLUTION_SECONDS, &[]).len(), 2);
        assert_eq!(metrics.counter(RESOLUTION_START, &[("from", "roots")]), 1);
        assert_eq!(metrics.counter(RESOLUTION_START, &[("from", "cache")]), 1);
        assert_eq!(
            metrics.counter(
                CACHE_LOOKUPS,
                &[("cache", "delegation"), ("result", "miss")]
            ),
            1
        );
        assert_eq!(
            metrics.counter(CACHE_LOOKUPS, &[("cache", "delegation"), ("result", "hit")]),
            1
        );
        assert_eq!(
            metrics.counter(UPSTREAM_REPLIES, &[("outcome", "referral")]),
            2
        );
        assert_eq!(
            metrics.counter(UPSTREAM_REPLIES, &[("outcome", "answer")]),
            2
        );
        assert_eq!(metrics.counter(MINIMISATION, &[("event", "shortened")]), 2);
    }

    #[tokio::test]
    async fn failures_are_reported_by_reason() {
        use crate::telemetry::*;
        let (_, metrics) = capture::record(async {
            // Nobody answers.
            let (net, _) = network(|_, _| Reply::Silent);
            let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), config());
            let _ = tower::Service::call(&mut recursor, lookup("example.com.")).await;

            // Too small a budget.
            let (net, _) = network(three_level);
            let small = RecursorConfig {
                max_queries: 1,
                ..config()
            };
            let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), small);
            let _ = tower::Service::call(&mut recursor, lookup("www.example.com.")).await;
        })
        .await;
        assert_eq!(metrics.counter(RESOLUTIONS, &[("result", "servfail")]), 2);
        assert_eq!(
            metrics.counter(RESOLUTION_FAILURES, &[("reason", "unreachable")]),
            1
        );
        assert_eq!(
            metrics.counter(RESOLUTION_FAILURES, &[("reason", "budget")]),
            1
        );
        assert_eq!(
            metrics.counter(UPSTREAM_REPLIES, &[("outcome", "transport_error")]),
            1
        );
    }

    #[tokio::test]
    async fn minimisation_fallbacks_are_reported_by_kind() {
        use crate::telemetry::*;
        let (_, metrics) = capture::record(async {
            let (net, _) = network(|_, query| {
                if query.name().num_labels() < 3 {
                    nxdomain(".")
                } else {
                    answer_a("www.example.com.", "192.0.2.80")
                }
            });
            let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), minimising());
            tower::Service::call(&mut recursor, lookup("www.example.com."))
                .await
                .unwrap();

            // Cut off after one short query.
            let (net, _) = network(|_, query| {
                if query.query_type() == RecordType::NS {
                    nxdomain_nodata(".")
                } else {
                    answer_a("a.b.c.d.example.com.", "192.0.2.1")
                }
            });
            let cut = RecursorConfig {
                max_minimised: 1,
                ..minimising()
            };
            let mut recursor = Recursor::new(net, no_ns_addr(), cache(), roots(ROOT), cut);
            tower::Service::call(&mut recursor, lookup("a.b.c.d.example.com."))
                .await
                .unwrap();
        })
        .await;
        assert_eq!(
            metrics.counter(MINIMISATION, &[("event", "fallback_nxdomain")]),
            1
        );
        assert_eq!(metrics.counter(MINIMISATION, &[("event", "continue")]), 1);
        assert_eq!(metrics.counter(MINIMISATION, &[("event", "cutoff")]), 1);
    }

    #[tokio::test]
    async fn nameserver_lookups_are_counted() {
        use crate::telemetry::{NS_ADDR, capture};
        let (_, metrics) = capture::record(async {
            let (net, _) = network(|server, query| match server.to_string().as_str() {
                ROOT => referral_to(
                    "example.com.",
                    &[("ns1.example.com.", None), ("ns.hosting.net.", None)],
                ),
                _ => answer_a(&query.name().to_string(), "192.0.2.1"),
            });
            let ns_addr = service_fn(|_: NsLookup| async { Ok(vec![ip("10.9.9.9")]) });
            let mut recursor = Recursor::new(net, ns_addr, cache(), roots(ROOT), config());
            tower::Service::call(&mut recursor, lookup("example.com."))
                .await
                .unwrap();
        })
        .await;
        assert_eq!(metrics.counter(NS_ADDR, &[("result", "found")]), 1);
        // The in-zone name is never looked up, only counted.
        assert_eq!(
            metrics.counter(NS_ADDR, &[("result", "skipped_in_zone")]),
            1
        );
    }
}
