//! Looking up the addresses of nameservers which came without glue.
//!
//! The lookup re-enters the *top* of the resolver stack, so the answer cache,
//! coalescing and limits all apply. The stack therefore has to refer to
//! itself, which is done by tying a knot: build the stack with an
//! [`NsAddr`] taken from an empty [`StackHandle`], then give the handle the
//! finished stack with [`StackHandle::set`].
//!
//! The handle *owns* the stack, and `NsAddr` only holds a weak reference to
//! it, so there is no reference cycle: dropping the last `StackHandle` drops
//! the stack.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll};

use chateau::services::SharedService;
use futures::future::BoxFuture;
use tower::ServiceExt as _;
use tracing::debug;
use walnut_proto::op::{Query, ResponseCode};
use walnut_proto::rr::{RData, RecordType};

use super::iterate::NsLookup;
use crate::authority::LookupError;
use crate::lookup::QueryLookup;
use crate::messages::DnsQuery;

type Stack = SharedService<DnsQuery, QueryLookup, LookupError>;

/// Owns the finished resolver stack, so that [`NsAddr`] can call back into it.
#[derive(Debug, Clone, Default)]
pub struct StackHandle(Arc<OnceLock<Stack>>);

impl StackHandle {
    /// An empty handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Give the handle its stack. Returns the stack back if already set.
    pub fn set<S>(&self, stack: S) -> Result<(), Stack>
    where
        S: tower::Service<DnsQuery, Response = QueryLookup, Error = LookupError>
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        self.0.set(SharedService::new(stack))
    }

    /// A nameserver-address resolver which calls this handle's stack.
    pub fn ns_addr(&self) -> NsAddr {
        NsAddr(Arc::downgrade(&self.0))
    }
}

/// The handle is itself the stack, once set.
impl tower::Service<DnsQuery> for StackHandle {
    type Response = QueryLookup;
    type Error = LookupError;
    type Future = BoxFuture<'static, Result<QueryLookup, LookupError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, query: DnsQuery) -> Self::Future {
        let stack = self.0.get().cloned();
        Box::pin(async move {
            match stack {
                Some(mut stack) => stack.ready().await?.call(query).await,
                None => Err(LookupError::ResponseCode(ResponseCode::ServFail)),
            }
        })
    }
}

/// Resolves nameserver names to addresses by asking the whole stack for `A`
/// and `AAAA` records, as sub-queries of the resolution that needs them.
#[derive(Debug, Clone)]
pub struct NsAddr(Weak<OnceLock<Stack>>);

impl tower::Service<NsLookup> for NsAddr {
    type Response = Vec<IpAddr>;
    type Error = LookupError;
    type Future = BoxFuture<'static, Result<Vec<IpAddr>, LookupError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, lookup: NsLookup) -> Self::Future {
        let stack = self.0.upgrade().and_then(|lock| lock.get().cloned());
        Box::pin(async move {
            let Some(stack) = stack else {
                return Err(LookupError::ResponseCode(ResponseCode::ServFail));
            };

            let ask = |record_type| {
                let query = lookup
                    .parent
                    .child(Query::query(lookup.name.clone(), record_type));
                let mut stack = stack.clone();
                async move { stack.ready().await?.call(query).await }
            };
            let (v6, v4) = futures::join!(ask(RecordType::AAAA), ask(RecordType::A));

            // One family failing is fine; both failing is a failure.
            if let (Err(error), Err(_)) = (&v4, &v6) {
                debug!(ns = %lookup.name, %error, "no address for nameserver");
                return v4.map(|_| Vec::new());
            }
            let mut addrs = Vec::new();
            for found in [v4, v6].into_iter().flatten() {
                addrs.extend(addresses(&found));
            }
            Ok(addrs)
        })
    }
}

/// Every address in the answer section (which may have followed CNAMEs).
fn addresses(lookup: &QueryLookup) -> impl Iterator<Item = IpAddr> + '_ {
    lookup.answer_records().filter_map(|r| match r.rdata() {
        RData::A(a) => Some(IpAddr::from(a.0)),
        RData::AAAA(a) => Some(IpAddr::from(a.0)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::AnswerCacheLayer;
    use crate::database::ConnectionManager;
    use crate::database::cache::SQLiteCache;
    use crate::recursor::cname::CNameResolverLayer;
    use crate::recursor::coalesce::CoalesceLayer;
    use crate::recursor::iterate::tests::*;
    use crate::recursor::limit::{QueryCountLimitLayer, RecursionLimitLayer};
    use crate::recursor::{Recursor, RecursorConfig};
    use tower::{Service, ServiceBuilder};
    use walnut_proto::rr::RData;

    const ROOT: &str = "10.0.0.1";
    const HOSTING: &str = "10.9.9.9";

    /// The root also hosts `hosting.net`; `example.com` is delegated to a
    /// nameserver with no glue, which is named under `hosting.net`.
    fn world(server: IpAddr, query: &Query) -> Reply {
        let qname = query.name().to_lowercase().to_string();
        let qtype = query.query_type();
        match (server.to_string().as_str(), qname.as_str(), qtype) {
            (ROOT, "ns.hosting.net." | "host.hosting.net.", RecordType::A) => answer_a(
                &qname,
                if qname.starts_with("ns") {
                    HOSTING
                } else {
                    "192.0.2.7"
                },
            ),
            (ROOT, "ns.hosting.net." | "host.hosting.net.", _) => {
                reply(|m| m.metadata.authoritative = true)
            }
            (ROOT, _, _) => referral_to("example.com.", &[("ns.hosting.net.", None)]),
            (HOSTING, "www.example.com.", RecordType::A) => reply(|m| {
                m.metadata.authoritative = true;
                m.add_answer(walnut_proto::rr::Record::from_rdata(
                    name("www.example.com."),
                    ttl(),
                    RData::CNAME(walnut_proto::rr::rdata::CNAME(name("host.hosting.net."))),
                ));
            }),
            _ => Reply::Silent,
        }
    }

    async fn sqlite() -> Arc<SQLiteCache> {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        Arc::new(
            SQLiteCache::new(ConnectionManager::from(connection), Default::default())
                .await
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn the_whole_stack_resolves_through_itself() {
        let (net, asked) = network(world);
        let handle = StackHandle::new();
        let recursor = Recursor::new(
            net,
            handle.ns_addr(),
            Arc::new(crate::recursor::delegation::MemoryDelegationCache::default()),
            roots(ROOT),
            RecursorConfig {
                servers_per_zone: 1,
                qname_minimisation: false,
                ..Default::default()
            },
        );
        let stack = ServiceBuilder::new()
            .layer(CoalesceLayer::new())
            .layer(AnswerCacheLayer::new(sqlite().await))
            .map_err(LookupError::from)
            .layer(QueryCountLimitLayer::new(32))
            .map_err(LookupError::from)
            .layer(RecursionLimitLayer::new(8))
            .layer(CNameResolverLayer::new(8))
            .service(recursor);
        assert!(handle.set(stack).is_ok());

        let mut top = handle.clone();
        let found = top.call(lookup("www.example.com.")).await.unwrap();
        let addrs: Vec<_> = addresses(&found).collect();
        assert_eq!(addrs, [IpAddr::from([192, 0, 2, 7])]);
        let upstream = asked.lock().len();
        assert!(upstream >= 3, "{upstream}");

        // Everything, including the nameserver's address, is now cached.
        let again = top.call(lookup("www.example.com.")).await.unwrap();
        assert_eq!(addresses(&again).count(), 1);
        assert_eq!(asked.lock().len(), upstream);
    }

    #[tokio::test]
    async fn an_unset_handle_is_servfail() {
        let handle = StackHandle::new();
        let mut ns_addr = handle.ns_addr();
        let error = ns_addr
            .call(NsLookup {
                name: name("ns.example."),
                parent: lookup("example."),
            })
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            LookupError::ResponseCode(ResponseCode::ServFail)
        ));
    }

    #[tokio::test]
    async fn dropping_the_handle_drops_the_stack() {
        let handle = StackHandle::new();
        let (net, _) = network(|_, _| Reply::Silent);
        let recursor = Recursor::new(
            net,
            handle.ns_addr(),
            Arc::new(crate::recursor::delegation::MemoryDelegationCache::default()),
            roots(ROOT),
            RecursorConfig::default(),
        );
        assert!(handle.set(recursor).is_ok());
        let mut ns_addr = handle.ns_addr();
        drop(handle);

        let error = ns_addr
            .call(NsLookup {
                name: name("ns.example."),
                parent: lookup("example."),
            })
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            LookupError::ResponseCode(ResponseCode::ServFail)
        ));
    }
}
