//! A semantic-level answer cache.
//!
//! [`AnswerCache`] sits in a resolver stack above the recursor, in terms of
//! [`DnsQuery`] and [`QueryLookup`]. (The wire-level [`DnsCacheService`]
//! does the same job for a stub client's [`DnsRequest`].) Cache failures never
//! fail a query: a broken cache is a slow resolver, not a dead one.
//!
//! [`DnsCacheService`]: super::DnsCacheService
//! [`DnsRequest`]: crate::messages::DnsRequest

use crate::telemetry;
use ::metrics::counter;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use jiff::Timestamp;
use tracing::{trace, warn};

use super::DnsCache;
use crate::authority::LookupError;
use crate::lookup::QueryLookup;
use crate::messages::DnsQuery;

/// Layer which answers from, and fills, a [`DnsCache`].
#[derive(Debug)]
pub struct AnswerCacheLayer<C: ?Sized> {
    cache: Arc<C>,
}

impl<C: ?Sized> Clone for AnswerCacheLayer<C> {
    fn clone(&self) -> Self {
        Self {
            cache: self.cache.clone(),
        }
    }
}

impl<C: ?Sized> AnswerCacheLayer<C> {
    pub fn new(cache: Arc<C>) -> Self {
        Self { cache }
    }
}

impl<C: ?Sized, S> tower::Layer<S> for AnswerCacheLayer<C> {
    type Service = AnswerCache<C, S>;

    fn layer(&self, inner: S) -> Self::Service {
        AnswerCache {
            inner,
            cache: self.cache.clone(),
        }
    }
}

/// A semantic-level answer cache.
///
/// It sits in a resolver stack above the recursor, in terms of [`DnsQuery`] and
/// [`QueryLookup`]. (The wire-level [`DnsCacheService`](super::DnsCacheService) does the
/// same job for a stub client's [`DnsRequest`](crate::messages::DnsRequest).) Cache
/// failures never fail a query: a broken cache is a slow resolver, not a dead one.
#[derive(Debug)]
pub struct AnswerCache<C: ?Sized, S> {
    inner: S,
    cache: Arc<C>,
}

impl<C: ?Sized, S: Clone> Clone for AnswerCache<C, S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            cache: self.cache.clone(),
        }
    }
}

impl<C: ?Sized, S> AnswerCache<C, S> {
    pub fn new(inner: S, cache: Arc<C>) -> Self {
        Self { inner, cache }
    }
}

impl<C, S> tower::Service<DnsQuery> for AnswerCache<C, S>
where
    C: DnsCache + Send + Sync + ?Sized + 'static,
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
        let cache = self.cache.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            match cache.get(query.query().clone(), Timestamp::now()).await {
                Ok(Some(hit)) => {
                    counter!(telemetry::CACHE_LOOKUPS, "cache" => "answer", "result" => "hit")
                        .increment(1);
                    trace!("answer cache hit");
                    return Ok(hit);
                }
                Ok(None) => {
                    counter!(telemetry::CACHE_LOOKUPS, "cache" => "answer", "result" => "miss")
                        .increment(1);
                }
                Err(error) => {
                    counter!(telemetry::CACHE_LOOKUPS, "cache" => "answer", "result" => "error")
                        .increment(1);
                    warn!(%error, "answer cache lookup failed");
                }
            }

            let lookup = inner.call(query).await?;
            if (lookup.is_success() || lookup.is_negative())
                && let Err(error) = cache.insert(&lookup, Timestamp::now()).await
            {
                warn!(%error, "could not cache answer");
            }
            Ok(lookup)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::ConnectionManager;
    use crate::database::cache::SQLiteCache;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::{Service, ServiceExt as _, service_fn};
    use walnut_proto::op::{Query, ResponseCode};
    use walnut_proto::rr::rdata::A;
    use walnut_proto::rr::{RData, RecordType};

    async fn sqlite() -> Arc<SQLiteCache> {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        Arc::new(
            SQLiteCache::new(ConnectionManager::from(connection), Default::default())
                .await
                .unwrap(),
        )
    }

    fn query(name: &str) -> DnsQuery {
        DnsQuery::from(Query::query(name.parse().unwrap(), RecordType::A))
    }

    fn upstream(
        calls: Arc<AtomicUsize>,
        result: fn(Query) -> Result<QueryLookup, LookupError>,
    ) -> impl Service<
        DnsQuery,
        Response = QueryLookup,
        Error = LookupError,
        Future = impl Future<Output = Result<QueryLookup, LookupError>> + Send,
    > + Clone {
        service_fn(move |query: DnsQuery| {
            calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(result(query.query().clone()))
        })
    }

    fn positive(query: Query) -> Result<QueryLookup, LookupError> {
        Ok(QueryLookup::from_rdata(
            query,
            RData::A(A::new(192, 0, 2, 1)),
        ))
    }

    #[tokio::test]
    async fn second_lookup_is_served_from_the_cache() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = AnswerCache::new(upstream(calls.clone(), positive), sqlite().await);

        for _ in 0..3 {
            let lookup = service
                .clone()
                .oneshot(query("example.com."))
                .await
                .unwrap();
            assert_eq!(lookup.answer_records().count(), 1);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        service
            .clone()
            .oneshot(query("other.example."))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn errors_are_not_cached() {
        let calls = Arc::new(AtomicUsize::new(0));
        let service = AnswerCache::new(
            upstream(calls.clone(), |_| {
                Err(LookupError::ResponseCode(ResponseCode::ServFail))
            }),
            sqlite().await,
        );
        for _ in 0..2 {
            service
                .clone()
                .oneshot(query("example.com."))
                .await
                .unwrap_err();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_broken_cache_does_not_break_resolution() {
        struct Broken;
        #[async_trait::async_trait]
        impl DnsCache for Broken {
            async fn insert(
                &self,
                _: &QueryLookup,
                _: Timestamp,
            ) -> Result<(), super::super::BoxError> {
                Err("insert".into())
            }
            async fn get(
                &self,
                _: Query,
                _: Timestamp,
            ) -> Result<Option<QueryLookup>, super::super::BoxError> {
                Err("get".into())
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let mut service = AnswerCache::new(upstream(calls.clone(), positive), Arc::new(Broken));
        let lookup = service
            .ready()
            .await
            .unwrap()
            .call(query("example.com."))
            .await
            .unwrap();
        assert_eq!(lookup.answer_records().count(), 1);
    }

    #[tokio::test]
    async fn lookups_are_counted_as_hits_and_misses() {
        use crate::telemetry::{CACHE_LOOKUPS, CACHE_OPERATION_SECONDS, capture};
        let (_, metrics) = capture::record(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let service = AnswerCache::new(upstream(calls, positive), sqlite().await);
            for _ in 0..3 {
                service
                    .clone()
                    .oneshot(query("example.com."))
                    .await
                    .unwrap();
            }
        })
        .await;
        let answer =
            |result| metrics.counter(CACHE_LOOKUPS, &[("cache", "answer"), ("result", result)]);
        assert_eq!((answer("miss"), answer("hit")), (1, 2));
        // The SQLite cache timed its operations.
        assert_eq!(
            metrics
                .histogram(
                    CACHE_OPERATION_SECONDS,
                    &[("cache", "answer"), ("op", "get")]
                )
                .len(),
            3
        );
        assert_eq!(
            metrics
                .histogram(
                    CACHE_OPERATION_SECONDS,
                    &[("cache", "answer"), ("op", "insert")]
                )
                .len(),
            1
        );
    }
}
