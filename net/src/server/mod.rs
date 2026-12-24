use crate::telemetry;
use ::metrics::counter;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use tracing::trace;
use walnut_proto::op::{Message, MessageType, OpCode, ResponseCode};
use walnut_proto::rr::RecordType;

use crate::authority::{LookupError, Search};
use crate::cache::QueryLookup;
use crate::error::HickoryError;
use crate::messages::DnsQuery;
use crate::{Catalog, Lookup};

pub mod connection;
pub mod recursion;
// pub mod request;
pub mod response;
pub mod stream;
pub mod udp;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A layer for finalizing responses.
///
/// This is the single place where a response header is derived from the
/// request header. It captures the request's ID, opcode, RD, CD flags and
/// question section, passes the request inward, and then stamps those onto
/// whatever comes back. Errors from inner services are mapped to a response
/// code by [`response_code_for_error`], so handlers never need to build a
/// response message just to report a failure.
#[derive(Debug, Clone)]
pub struct MessageMetadataLayer {
    _priv: (),
}

impl MessageMetadataLayer {
    pub fn new() -> Self {
        Self { _priv: () }
    }
}

impl Default for MessageMetadataLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> tower::layer::Layer<S> for MessageMetadataLayer {
    type Service = MessageMetadata<S>;

    fn layer(&self, inner: S) -> Self::Service {
        MessageMetadata { inner }
    }
}

/// Map an error from a request handler to the response code which should be
/// sent to the client, or `None` if the error is not one which can be
/// answered (connection-level failures, or a response received as a request).
pub fn response_code_for_error(error: &HickoryError) -> Option<ResponseCode> {
    match error {
        HickoryError::LookupError(LookupError::ResponseCode(code)) => Some(*code),
        HickoryError::LookupError(_) => Some(ResponseCode::ServFail),
        // The request could not be understood.
        HickoryError::Protocol(_) => Some(ResponseCode::FormErr),
        HickoryError::ResponseAsRequest
        | HickoryError::NotDnsMessage
        | HickoryError::Closed
        | HickoryError::Send(_)
        | HickoryError::Recv(_)
        | HickoryError::Panic(_) => None,
    }
}

/// Service for deriving response headers from request headers, and for
/// converting handler errors into responses.
#[derive(Debug, Clone)]
pub struct MessageMetadata<S> {
    inner: S,
}

impl<S> tower::Service<Message> for MessageMetadata<S>
where
    S: tower::Service<Message, Response = Message, Error = HickoryError> + Clone + Send + 'static,
    S::Future: Send,
{
    type Response = Message;

    type Error = HickoryError;

    type Future = BoxFuture<'static, Result<Message, HickoryError>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        let service = self.inner.clone();
        let mut service = std::mem::replace(&mut self.inner, service);

        let request_header = req.metadata;
        let queries = req.queries.clone();

        Box::pin(async move {
            let mut message = match service.call(req).await {
                Ok(message) => message,
                Err(error) => match response_code_for_error(&error) {
                    None => {
                        counter!(telemetry::SERVER_UNANSWERED).increment(1);
                        return Err(error);
                    }
                    Some(code) => {
                        trace!(%error, "responding to request with error");
                        Message::error_msg(request_header.id, request_header.op_code, code)
                    }
                },
            };

            let metadata = &mut message.metadata;
            metadata.id = request_header.id;
            metadata.op_code = request_header.op_code;
            metadata.message_type = MessageType::Response;
            metadata.recursion_desired = request_header.recursion_desired;
            metadata.checking_disabled = request_header.checking_disabled;
            // Recursion is not offered unless a `RecursionGate` in front says so.
            metadata.recursion_available = false;
            counter!(telemetry::SERVER_RESPONSES, "rcode" => metadata.response_code.to_string())
                .increment(1);

            if message.queries.is_empty() {
                message.queries = queries;
            }

            Ok(message)
        })
    }
}

#[derive(Debug, Clone)]
pub struct ValidateLookupLayer {
    _priv: (),
}

impl ValidateLookupLayer {
    pub fn new() -> Self {
        Self { _priv: () }
    }
}

impl Default for ValidateLookupLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> tower::Layer<S> for ValidateLookupLayer {
    type Service = ValidateLookup<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ValidateLookup { inner }
    }
}

/// A service that validates an incoming request as a DNS Query,
/// ensuring that it has one query exactly, and otherwise returning
/// a FormErr response.
#[derive(Debug, Clone)]
pub struct ValidateLookup<S> {
    inner: S,
}

impl<S> tower::Service<Message> for ValidateLookup<S>
where
    S: tower::Service<DnsQuery, Response = QueryLookup> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Into<HickoryError>,
{
    type Response = Message;

    type Error = HickoryError;

    type Future = BoxFuture<'static, Result<Message, HickoryError>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        let service = self.inner.clone();
        let mut service = std::mem::replace(&mut self.inner, service);

        Box::pin(async move {
            let query: DnsQuery = match req.try_into() {
                Ok(query) => query,
                Err(error) => {
                    trace!(%error, "invalid request format");
                    return Err(HickoryError::LookupError(LookupError::ResponseCode(
                        ResponseCode::FormErr,
                    )));
                }
            };
            let dnssec_ok = query.extensions().is_some_and(|e| e.flags().dnssec_ok);
            let query_type = query.query().query_type();
            let lookup = service.call(query).await.map_err(Into::into)?;
            let mut response = Message::from(lookup);
            if !dnssec_ok {
                // A cached or recursive answer may hold records which this client did not
                // ask for (RFC 4035 section 3.2.1).
                response.authorities.retain(|record| {
                    let record_type = record.record_type();
                    record_type == query_type
                        || !matches!(
                            record_type,
                            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3
                        )
                });
            }
            Ok(response)
        })
    }
}

#[derive(Debug, Clone)]
pub struct ValidateRequestLayer {
    _priv: (),
}

impl ValidateRequestLayer {
    pub fn new() -> Self {
        Self { _priv: () }
    }
}

impl Default for ValidateRequestLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> tower::Layer<S> for ValidateRequestLayer {
    type Service = ValidateRequest<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ValidateRequest { inner }
    }
}

/// A service which validates the envelope of an incoming request and routes
/// it by opcode.
///
/// - Messages which are responses (QR=1) are rejected with
///   [`HickoryError::ResponseAsRequest`].
/// - `Query` messages are passed to the inner service.
/// - Every other opcode (`Update`, `Notify`, `Status`, unknown) is answered
///   with `NOTIMP`, rather than being mistaken for a query. When Update
///   support is wired up, it should be added as a separate arm here.
#[derive(Debug, Clone)]
pub struct ValidateRequest<S> {
    inner: S,
}

impl<S> tower::Service<Message> for ValidateRequest<S>
where
    S: tower::Service<Message, Response = Message> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Into<HickoryError>,
{
    type Response = Message;

    type Error = HickoryError;

    type Future = BoxFuture<'static, Result<Message, HickoryError>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        let svc = self.inner.clone();
        let mut svc = std::mem::replace(&mut self.inner, svc);
        match (req.metadata.message_type, req.metadata.op_code) {
            (MessageType::Response, _) => {
                Box::pin(async move { Err(HickoryError::ResponseAsRequest) })
            }
            (MessageType::Query, OpCode::Query) => {
                Box::pin(async move { svc.call(req).await.map_err(Into::into) })
            }
            (MessageType::Query, op_code) => {
                trace!(%op_code, "unsupported opcode");
                Box::pin(async move {
                    Err(HickoryError::LookupError(LookupError::ResponseCode(
                        ResponseCode::NotImp,
                    )))
                })
            }
        }
    }
}

/// Catalog service for handling messages
#[derive(Debug, Clone)]
pub struct CatalogService<A> {
    catalog: Catalog<A>,
}

impl<A> CatalogService<A> {
    pub fn new(catalog: Catalog<A>) -> Self {
        Self { catalog }
    }
}

impl<A> tower::Service<DnsQuery> for CatalogService<A>
where
    A: Search + Lookup + Send + 'static,
{
    type Response = QueryLookup;

    type Error = LookupError;

    type Future = BoxFuture<'static, Result<QueryLookup, LookupError>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: DnsQuery) -> Self::Future {
        let catalog = self.catalog.clone();
        Box::pin(async move { catalog.handle_lookup(req).await })
    }
}
