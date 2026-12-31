//! Joining identical in-flight resolutions into one.
//!
//! A recursor does a lot of work per query, and popular names are asked for
//! many times at once. [`Coalesce`] lets the first caller do the work and
//! hands the same result to everyone who asks for the same question while it
//! is running.
//!
//! Only top-level queries (depth 0) are coalesced. A sub-query issued while
//! resolving a name (a CNAME target, a nameserver address) may legitimately
//! ask for something already in flight further up its own chain, and joining
//! it would make the resolution wait on itself. Sub-queries go straight
//! through.
//!
//! A joined caller shares the first caller's result, and with it the first
//! caller's budget and deadline; it is not charged anything itself.

use crate::telemetry;
use ::metrics::counter;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use futures::FutureExt as _;
use futures::future::{BoxFuture, Shared};
use parking_lot::Mutex;
use walnut_proto::op::ResponseCode;
use walnut_proto::rr::{DNSClass, Name, RecordType};

use crate::authority::LookupError;
use crate::lookup::QueryLookup;
use crate::messages::DnsQuery;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    name: Name,
    record_type: RecordType,
    class: DNSClass,
    dnssec_ok: bool,
}

impl Key {
    fn new(query: &DnsQuery) -> Self {
        Self {
            name: query.name().to_lowercase(),
            record_type: query.query_type(),
            class: query.query_class(),
            dnssec_ok: query.extensions().is_some_and(|e| e.flags().dnssec_ok),
        }
    }
}

type Outcome = Result<QueryLookup, Arc<LookupError>>;
type InFlight = Shared<BoxFuture<'static, Outcome>>;

#[derive(Debug, Default)]
struct Table {
    next: AtomicU64,
    flights: Mutex<HashMap<Key, (u64, InFlight)>>,
}

/// Layer which coalesces identical in-flight queries.
#[derive(Debug, Clone, Default)]
pub struct CoalesceLayer {
    table: Arc<Table>,
}

impl CoalesceLayer {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<S> tower::Layer<S> for CoalesceLayer {
    type Service = Coalesce<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Coalesce {
            inner,
            table: self.table.clone(),
        }
    }
}

/// See the [module documentation](self).
#[derive(Debug, Clone)]
pub struct Coalesce<S> {
    inner: S,
    table: Arc<Table>,
}

impl<S> Coalesce<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            table: Default::default(),
        }
    }

    /// How many distinct queries are in flight.
    pub fn in_flight(&self) -> usize {
        self.table.flights.lock().len()
    }
}

/// Make an error each joined caller can own. Errors which can't be cloned
/// are reported as SERVFAIL.
fn replicate(error: &LookupError) -> LookupError {
    match error {
        LookupError::NameExists => LookupError::NameExists,
        LookupError::ResponseCode(code) => LookupError::ResponseCode(*code),
        _ => LookupError::ResponseCode(ResponseCode::ServFail),
    }
}

impl<S> tower::Service<DnsQuery> for Coalesce<S>
where
    S: tower::Service<DnsQuery, Response = QueryLookup, Error = LookupError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = QueryLookup;
    type Error = LookupError;
    type Future = BoxFuture<'static, Result<QueryLookup, LookupError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, query: DnsQuery) -> Self::Future {
        if query.context().depth() > 0 {
            counter!(telemetry::COALESCE, "role" => "bypassed").increment(1);
            return Box::pin(self.inner.call(query));
        }

        let key = Key::new(&query);
        let table = self.table.clone();
        let (id, flight) = {
            let mut flights = table.flights.lock();
            match flights.get(&key) {
                Some((id, flight)) => {
                    counter!(telemetry::COALESCE, "role" => "joined").increment(1);
                    (*id, flight.clone())
                }
                None => {
                    counter!(telemetry::COALESCE, "role" => "leader").increment(1);
                    let clone = self.inner.clone();
                    let mut inner = std::mem::replace(&mut self.inner, clone);
                    let future = inner.call(query);
                    let flight: InFlight = async move { future.await.map_err(Arc::new) }
                        .boxed()
                        .shared();
                    let id = table.next.fetch_add(1, Ordering::Relaxed);
                    flights.insert(key.clone(), (id, flight.clone()));
                    (id, flight)
                }
            }
        };

        Box::pin(async move {
            let outcome = flight.await;
            // Whoever finishes first clears the entry; later arrivals start afresh.
            let mut flights = table.flights.lock();
            if flights.get(&key).is_some_and(|(current, _)| *current == id) {
                flights.remove(&key);
            }
            drop(flights);
            outcome.map_err(|e| replicate(&e))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tower::{Service, ServiceExt as _, service_fn};
    use walnut_proto::op::Query;

    fn query(name: &str) -> DnsQuery {
        DnsQuery::from(Query::query(name.parse().unwrap(), RecordType::A))
    }

    /// A slow service which counts the calls it gets.
    fn slow(
        calls: Arc<AtomicUsize>,
        fail: bool,
    ) -> impl Service<
        DnsQuery,
        Response = QueryLookup,
        Error = LookupError,
        Future = impl Future<Output = Result<QueryLookup, LookupError>> + Send,
    > + Clone {
        service_fn(move |query: DnsQuery| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if fail {
                    Err(LookupError::ResponseCode(ResponseCode::Refused))
                } else {
                    Ok(QueryLookup::no_records(
                        query.query().clone(),
                        ResponseCode::NoError,
                    ))
                }
            }
        })
    }

    #[tokio::test]
    async fn identical_queries_share_one_resolution() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Coalesce::new(slow(calls.clone(), false));

        let ask = |name: &'static str| {
            let service = service.clone();
            async move { service.oneshot(query(name)).await }
        };
        let (a, b, c) = tokio::join!(
            ask("example.com."),
            ask("EXAMPLE.com."),
            ask("example.com.")
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(service.in_flight(), 0);
    }

    #[tokio::test]
    async fn different_queries_do_not_share() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Coalesce::new(slow(calls.clone(), false));
        let (a, b) = tokio::join!(
            service.clone().oneshot(query("a.example.")),
            service.clone().oneshot(query("b.example.")),
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn later_queries_start_afresh() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Coalesce::new(slow(calls.clone(), false));
        service
            .clone()
            .oneshot(query("example.com."))
            .await
            .unwrap();
        service
            .clone()
            .oneshot(query("example.com."))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn errors_reach_every_caller() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Coalesce::new(slow(calls.clone(), true));
        let (a, b) = tokio::join!(
            service.clone().oneshot(query("example.com.")),
            service.clone().oneshot(query("example.com.")),
        );
        for result in [a, b] {
            assert!(matches!(
                result.unwrap_err(),
                LookupError::ResponseCode(ResponseCode::Refused)
            ));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn sub_queries_are_never_joined() {
        // A sub-query for the same name as a query in flight must not wait on it.
        let calls = Arc::new(AtomicUsize::new(0));
        let service = Coalesce::new(slow(calls.clone(), false));
        let parent = query("example.com.");
        let child = parent.child(Query::query("example.com.".parse().unwrap(), RecordType::A));
        let (a, b) = tokio::join!(
            service.clone().oneshot(parent),
            service.clone().oneshot(child),
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn roles_are_counted() {
        use crate::telemetry::{COALESCE, capture};
        let (_, metrics) = capture::record(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let service = Coalesce::new(slow(calls, false));
            let parent = query("example.com.");
            let child = parent.child(Query::query(
                "other.example.".parse().unwrap(),
                RecordType::A,
            ));
            let _ = tokio::join!(
                service.clone().oneshot(parent.clone()),
                service.clone().oneshot(parent),
                service.clone().oneshot(child),
            );
        })
        .await;
        assert_eq!(metrics.counter(COALESCE, &[("role", "leader")]), 1);
        assert_eq!(metrics.counter(COALESCE, &[("role", "joined")]), 1);
        assert_eq!(metrics.counter(COALESCE, &[("role", "bypassed")]), 1);
    }
}
