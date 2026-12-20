//! Retrying an exchange which failed in transit.

use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use serde::Deserialize;
use tower::ServiceExt as _;

use super::DnsClientError;
use super::exchange::ExchangeRequest;
use crate::messages::DnsResponse;

/// How many times, and for how long, to try an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct RetryConfig {
    /// Total tries, including the first. Zero is treated as one.
    pub attempts: usize,

    /// The longest the whole exchange, with all its retries, may take.
    /// Written like `"5s"` in config.
    #[serde(deserialize_with = "humantime_serde::deserialize")]
    pub timeout: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            attempts: 2,
            timeout: Duration::from_secs(5),
        }
    }
}

impl RetryConfig {
    pub fn new(attempts: usize, timeout: Duration) -> Self {
        Self { attempts, timeout }
    }
}

#[derive(Debug, Clone)]
pub struct RetryLayer {
    config: RetryConfig,
}

impl RetryLayer {
    pub fn new(config: RetryConfig) -> Self {
        Self { config }
    }
}

impl<S> tower::Layer<S> for RetryLayer {
    type Service = Retry<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Retry::new(inner, self.config)
    }
}

/// Tries an exchange again when the transport failed or timed out, up to a
/// number of attempts and an overall deadline.
///
/// An answer from the server is never retried, even an error response: asking
/// again would give the same answer. There is no delay between attempts. The
/// server which failed has been demoted by its own stats, so the next attempt
/// goes to a different one if there is one.
#[derive(Debug, Clone)]
pub struct Retry<S> {
    inner: S,
    config: RetryConfig,
}

impl<S> Retry<S> {
    pub fn new(inner: S, config: RetryConfig) -> Self {
        Self { inner, config }
    }
}

impl<S> tower::Service<ExchangeRequest> for Retry<S>
where
    S: tower::Service<ExchangeRequest, Response = DnsResponse, Error = DnsClientError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = DnsResponse;
    type Error = DnsClientError;
    type Future = BoxFuture<'static, Result<DnsResponse, DnsClientError>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: ExchangeRequest) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let config = self.config;
        let attempts = config.attempts.max(1);

        // Never wait past the resolution's own deadline.
        let timeout = match request.deadline {
            Some(deadline) => config
                .timeout
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
            None => config.timeout,
        };

        let exchange = async move {
            let mut last_error = DnsClientError::Timeout;
            for attempt in 1..=attempts {
                match inner.ready().await?.call(request.clone()).await {
                    Ok(response) => return Ok(response),
                    Err(error) if error.is_transport_failure() => {
                        tracing::debug!(attempt, attempts, %error, "exchange failed");
                        last_error = error;
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(last_error)
        };

        Box::pin(async move {
            tokio::time::timeout(timeout, exchange)
                .await
                .unwrap_or(Err(DnsClientError::Timeout))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{DnsRequest, DnsRequestOptions};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::{Service, service_fn};
    use walnut_proto::op::{Message, MessageType};

    fn request() -> ExchangeRequest {
        ExchangeRequest::new(
            DnsRequest::new(Message::query(), DnsRequestOptions::default()),
            vec![],
        )
    }

    fn response() -> DnsResponse {
        let mut message = Message::query();
        message.metadata.message_type = MessageType::Response;
        DnsResponse::from_message(message).unwrap()
    }

    /// A service which fails with `error` the first `failures` times, counting calls.
    fn flaky(
        failures: usize,
        error: fn() -> DnsClientError,
    ) -> (
        impl tower::Service<
            ExchangeRequest,
            Response = DnsResponse,
            Error = DnsClientError,
            Future = impl Future<Output = Result<DnsResponse, DnsClientError>> + Send,
        > + Clone
        + Send
        + 'static,
        Arc<AtomicUsize>,
    ) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let service = service_fn(move |_: ExchangeRequest| {
            let call = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if call < failures {
                    Err(error())
                } else {
                    Ok(response())
                }
            }
        });
        (service, calls)
    }

    #[tokio::test]
    async fn never_waits_past_the_request_deadline() {
        let service = service_fn(|_: ExchangeRequest| async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok::<_, DnsClientError>(response())
        });
        let mut retry = Retry::new(service, RetryConfig::new(2, Duration::from_secs(60)));
        let deadline = std::time::Instant::now() + Duration::from_millis(50);
        let started = std::time::Instant::now();
        let error = retry
            .call(request().with_deadline(Some(deadline)))
            .await
            .unwrap_err();
        assert!(matches!(error, DnsClientError::Timeout), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn defaults() {
        let config = RetryConfig::default();
        assert_eq!(config.attempts, 2);
        assert_eq!(config.timeout, Duration::from_secs(5));
    }

    #[tokio::test]
    async fn retries_a_transport_failure() {
        let (service, calls) = flaky(1, || DnsClientError::Closed);
        let mut retry = Retry::new(service, RetryConfig::default());
        retry.call(request()).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn gives_up_after_the_attempts() {
        let (service, calls) = flaky(10, || DnsClientError::Closed);
        let mut retry = Retry::new(service, RetryConfig::new(3, Duration::from_secs(5)));
        let error = retry.call(request()).await.unwrap_err();
        assert!(matches!(error, DnsClientError::Closed), "{error:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn does_not_retry_an_answer() {
        let (service, calls) = flaky(10, || {
            DnsClientError::Response(
                walnut_proto::op::Metadata::new(
                    0,
                    MessageType::Response,
                    walnut_proto::op::OpCode::Query,
                ),
                walnut_proto::op::ResponseCode::ServFail,
            )
        });
        let mut retry = Retry::new(service, RetryConfig::default());
        let error = retry.call(request()).await.unwrap_err();
        assert!(matches!(error, DnsClientError::Response(..)), "{error:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn zero_attempts_still_tries_once() {
        let (service, calls) = flaky(0, || DnsClientError::Closed);
        let mut retry = Retry::new(service, RetryConfig::new(0, Duration::from_secs(5)));
        retry.call(request()).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_deadline_bounds_every_attempt() {
        let service = service_fn(|_: ExchangeRequest| async {
            std::future::pending::<Result<DnsResponse, DnsClientError>>().await
        });
        let mut retry = Retry::new(service, RetryConfig::new(5, Duration::from_millis(50)));
        let started = std::time::Instant::now();
        let error = retry.call(request()).await.unwrap_err();
        assert!(matches!(error, DnsClientError::Timeout), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn config_is_human_readable() {
        let config: RetryConfig =
            toml_edit::de::from_str("attempts = 3\ntimeout = \"1500ms\"").unwrap();
        assert_eq!(config, RetryConfig::new(3, Duration::from_millis(1500)));
    }
}
