//! Limits on recursive resolution.
//!
//! These layers are stateless: the state they enforce (depth, upstream query
//! count) is carried by the request's [`ResolveContext`], so one limiter
//! instance can serve any number of concurrent resolutions, and clones of the
//! service can't disagree with each other. Whoever issues a sub-query is
//! responsible for deriving it with [`DnsQuery::child`], which deepens the
//! context and shares the query budget.

use walnut_proto::op::ResponseCode;

use crate::authority::LookupError;
use crate::messages::{DnsQuery, ResolveContext};

/// A request which carries a [`ResolveContext`].
pub trait HasContext {
    fn context(&self) -> &ResolveContext;
}

impl HasContext for DnsQuery {
    fn context(&self) -> &ResolveContext {
        DnsQuery::context(self)
    }
}

/// Layer which rejects requests nested deeper than `max_depth`.
#[derive(Debug, Clone)]
pub struct RecursionLimitLayer {
    max_depth: usize,
}

impl RecursionLimitLayer {
    pub fn new(max_depth: usize) -> Self {
        Self { max_depth }
    }
}

impl<S> tower::Layer<S> for RecursionLimitLayer {
    type Service = RecursionLimit<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RecursionLimit::new(inner, self.max_depth)
    }
}

/// Rejects requests whose context depth is at or beyond `max_depth`.
#[derive(Debug, Clone)]
pub struct RecursionLimit<S> {
    inner: S,
    max_depth: usize,
}

impl<S> RecursionLimit<S> {
    pub fn new(inner: S, max_depth: usize) -> Self {
        Self { inner, max_depth }
    }
}

impl<S, R> tower::Service<R> for RecursionLimit<S>
where
    S: tower::Service<R>,
    R: HasContext,
{
    type Response = S::Response;

    type Error = RecursionError<S::Error>;

    type Future = self::future::RecursionLimitFuture<S::Future>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(RecursionError::Service)
    }

    fn call(&mut self, req: R) -> Self::Future {
        if req.context().depth() >= self.max_depth {
            return self::future::RecursionLimitFuture::limit(self.max_depth);
        }
        self::future::RecursionLimitFuture::future(self.inner.call(req))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RecursionError<E> {
    #[error(transparent)]
    Service(E),

    #[error("Recursion depth {0} exceeded")]
    DepthExceeded(usize),
}

impl<E> RecursionError<E> {
    pub fn into_inner(self) -> Option<E> {
        match self {
            RecursionError::Service(e) => Some(e),
            RecursionError::DepthExceeded(_) => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LimitError<E> {
    #[error(transparent)]
    Service(E),

    #[error("Count {0} exceeded")]
    CountExceeded(usize),
}

impl<E> LimitError<E> {
    pub fn into_inner(self) -> Option<E> {
        match self {
            LimitError::Service(e) => Some(e),
            LimitError::CountExceeded(_) => None,
        }
    }
}

/// Exceeding a limit is a SERVFAIL to the client.
impl From<RecursionError<LookupError>> for LookupError {
    fn from(error: RecursionError<LookupError>) -> Self {
        error
            .into_inner()
            .unwrap_or(LookupError::ResponseCode(ResponseCode::ServFail))
    }
}

/// Exceeding a limit is a SERVFAIL to the client.
impl From<LimitError<LookupError>> for LookupError {
    fn from(error: LimitError<LookupError>) -> Self {
        error
            .into_inner()
            .unwrap_or(LookupError::ResponseCode(ResponseCode::ServFail))
    }
}

/// Layer which limits the total number of requests in one resolution.
#[derive(Debug, Clone)]
pub struct QueryCountLimitLayer {
    limit: usize,
}

impl QueryCountLimitLayer {
    pub fn new(limit: usize) -> Self {
        Self { limit }
    }
}

impl<S> tower::Layer<S> for QueryCountLimitLayer {
    type Service = QueryCountLimit<S>;

    fn layer(&self, inner: S) -> Self::Service {
        QueryCountLimit::new(inner, self.limit)
    }
}

/// Charges each request against the context's shared query budget, and
/// rejects it once `limit` requests have already been made.
///
/// The count lives in the [`ResolveContext`], so it is scoped to one
/// top-level resolution rather than to the service or its clones.
#[derive(Debug, Clone)]
pub struct QueryCountLimit<S> {
    inner: S,
    limit: usize,
}

impl<S> QueryCountLimit<S> {
    pub fn new(inner: S, limit: usize) -> Self {
        Self { inner, limit }
    }
}

impl<S, R> tower::Service<R> for QueryCountLimit<S>
where
    S: tower::Service<R>,
    R: HasContext,
{
    type Response = S::Response;

    type Error = LimitError<S::Error>;

    type Future = self::future::LimitFuture<S::Future>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(LimitError::Service)
    }

    fn call(&mut self, req: R) -> Self::Future {
        if req.context().charge() >= self.limit {
            return self::future::LimitFuture::limit(self.limit);
        }
        self::future::LimitFuture::future(self.inner.call(req))
    }
}

mod future {
    use std::{pin::Pin, task::Poll};

    use super::{LimitError, RecursionError};

    #[derive(Debug)]
    #[pin_project::pin_project(project=LimitStateProject)]
    enum LimitState<F> {
        Future(#[pin] F),
        LimitExceeded(usize),
    }

    #[derive(Debug)]
    #[pin_project::pin_project]
    pub struct RecursionLimitFuture<F> {
        #[pin]
        state: LimitState<F>,
    }

    impl<F> RecursionLimitFuture<F> {
        pub(super) fn future(future: F) -> Self {
            RecursionLimitFuture {
                state: LimitState::Future(future),
            }
        }

        pub(super) fn limit(depth: usize) -> Self {
            RecursionLimitFuture {
                state: LimitState::LimitExceeded(depth),
            }
        }
    }

    impl<F, R, E> Future for RecursionLimitFuture<F>
    where
        F: Future<Output = Result<R, E>>,
    {
        type Output = Result<R, RecursionError<E>>;

        fn poll(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            match self.project().state.project() {
                LimitStateProject::Future(pin) => {
                    pin.poll(cx).map_err(|error| RecursionError::Service(error))
                }
                LimitStateProject::LimitExceeded(limit) => {
                    Poll::Ready(Err(RecursionError::DepthExceeded(*limit)))
                }
            }
        }
    }

    #[derive(Debug)]
    #[pin_project::pin_project]
    pub struct LimitFuture<F> {
        #[pin]
        state: LimitState<F>,
    }

    impl<F> LimitFuture<F> {
        pub(super) fn future(future: F) -> Self {
            LimitFuture {
                state: LimitState::Future(future),
            }
        }

        pub(super) fn limit(depth: usize) -> Self {
            LimitFuture {
                state: LimitState::LimitExceeded(depth),
            }
        }
    }

    impl<F, R, E> Future for LimitFuture<F>
    where
        F: Future<Output = Result<R, E>>,
    {
        type Output = Result<R, LimitError<E>>;

        fn poll(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            match self.project().state.project() {
                LimitStateProject::Future(pin) => {
                    pin.poll(cx).map_err(|error| LimitError::Service(error))
                }
                LimitStateProject::LimitExceeded(limit) => {
                    Poll::Ready(Err(LimitError::CountExceeded(*limit)))
                }
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::convert::Infallible;

    use tower::{Service, ServiceExt as _};
    use walnut_proto::{
        op::Query,
        rr::{Name, RecordType},
    };

    use super::*;

    fn query() -> DnsQuery {
        DnsQuery::new(
            Query::query(Name::from_utf8("example.com.").unwrap(), RecordType::A),
            None,
        )
    }

    fn ok() -> impl Service<DnsQuery, Response = (), Error = Infallible, Future: Send> + Clone {
        tower::service_fn(|_: DnsQuery| async { Ok::<_, Infallible>(()) })
    }

    #[tokio::test]
    async fn depth_comes_from_request() {
        let svc = RecursionLimit::new(ok(), 2);

        let q = query();
        let q1 = q.child(q.query().clone());
        let q2 = q1.child(q1.query().clone());

        svc.clone().oneshot(q).await.unwrap();
        svc.clone().oneshot(q1).await.unwrap();
        assert!(matches!(
            svc.clone().oneshot(q2).await,
            Err(RecursionError::DepthExceeded(2))
        ));
    }

    #[tokio::test]
    async fn depth_is_not_shared_between_resolutions() {
        let svc = RecursionLimit::new(ok(), 1);
        for _ in 0..5 {
            svc.clone().oneshot(query()).await.unwrap();
        }
    }

    #[tokio::test]
    async fn count_is_shared_across_clones_and_children_of_one_resolution() {
        let svc = QueryCountLimit::new(ok(), 3);
        let q = query();
        let child = q.child(q.query().clone());

        svc.clone().oneshot(q.clone()).await.unwrap();
        svc.clone().oneshot(child.clone()).await.unwrap();
        svc.clone().oneshot(q).await.unwrap();
        assert!(matches!(
            svc.clone().oneshot(child).await,
            Err(LimitError::CountExceeded(3))
        ));
    }

    #[tokio::test]
    async fn count_is_scoped_to_one_resolution() {
        let svc = QueryCountLimit::new(ok(), 1);
        for _ in 0..5 {
            svc.clone().oneshot(query()).await.unwrap();
        }
    }
}
