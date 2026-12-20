//! Checking that a response is the answer to the request.
//!
//! The transports match responses to requests as best they can (UDP by ID and
//! source address, HTTP by the request it answers), but only the exchange knows
//! what was asked. A response which fails these checks is not an answer to our
//! query, and is dropped before anything downstream can trust it.

use crate::telemetry;
use ::metrics::counter;
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use tower::ServiceExt as _;
use walnut_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};

use super::DnsClientError;
use super::exchange::ExchangeRequest;
use crate::messages::DnsResponse;

/// What a response has to agree with.
#[derive(Debug, Clone)]
struct Expected {
    id: u16,
    op_code: OpCode,
    queries: Vec<Query>,
}

impl Expected {
    fn of(request: &Message) -> Self {
        Self {
            id: request.metadata.id,
            op_code: request.metadata.op_code,
            queries: request.queries.clone(),
        }
    }

    /// Why `response` is not an answer to the request, if it is not.
    fn check(&self, response: &Message) -> Result<(), (&'static str, String)> {
        let metadata = &response.metadata;

        if metadata.message_type != MessageType::Response {
            return Err(("not_response", "message is not a response".into()));
        }
        if metadata.id != self.id {
            return Err((
                "id_mismatch",
                format!(
                    "response ID {} does not match request ID {}",
                    metadata.id, self.id
                ),
            ));
        }
        if metadata.op_code != self.op_code {
            return Err((
                "opcode_mismatch",
                format!(
                    "response opcode {} does not match request opcode {}",
                    metadata.op_code, self.op_code
                ),
            ));
        }

        // Servers copy the question into the response. Case is not compared
        // here: a name is the same name in any case, and 0x20 checking is its
        // own layer.
        if response.queries.is_empty() {
            // A server which rejects a request outright may leave the question
            // out. That is only believable when it also carries no data.
            let bare_error = metadata.response_code != ResponseCode::NoError
                && response.answers.is_empty()
                && response.authorities.is_empty()
                && response.additionals.is_empty();
            if bare_error {
                return Ok(());
            }
            return Err(("no_question", "response has no question".into()));
        }

        let same = response.queries.len() == self.queries.len()
            && response
                .queries
                .iter()
                .zip(&self.queries)
                .all(|(got, want)| {
                    got.name == want.name
                        && got.query_type == want.query_type
                        && got.query_class == want.query_class
                });
        if !same {
            return Err((
                "question_mismatch",
                "response question does not match the request".into(),
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResponseValidationLayer;

impl ResponseValidationLayer {
    pub fn new() -> Self {
        Self
    }
}

impl<S> tower::Layer<S> for ResponseValidationLayer {
    type Service = ResponseValidation<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ResponseValidation::new(inner)
    }
}

/// Fails a request whose response is not an answer to it.
///
/// The response must be a response, with the request's ID and opcode, and echo
/// its question. A response failing these checks is
/// [`DnsClientError::InvalidResponse`], which counts as a transport failure:
/// the genuine answer may have been lost to a forged one, so the request is
/// worth trying again.
#[derive(Debug, Clone)]
pub struct ResponseValidation<S> {
    inner: S,
}

impl<S> ResponseValidation<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S> tower::Service<ExchangeRequest> for ResponseValidation<S>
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
        let expected = Expected::of(&request.request);

        Box::pin(async move {
            let response = inner.ready().await?.call(request).await?;
            match expected.check(&response) {
                Ok(()) => Ok(response),
                Err((kind, reason)) => {
                    counter!(telemetry::RESPONSES_INVALID, "reason" => kind).increment(1);
                    // Off-path forgery attempts land here: counted, not shouted about.
                    tracing::debug!(kind, %reason, "dropping invalid response");
                    Err(DnsClientError::InvalidResponse(reason))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{DnsRequest, DnsRequestOptions};
    use tower::{Service, service_fn};
    use walnut_proto::op::Message;
    use walnut_proto::rr::RecordType;

    fn request() -> ExchangeRequest {
        let mut message = Message::query();
        message.metadata.id = 77;
        message.add_query(Query::query(
            "www.example.com.".parse().unwrap(),
            RecordType::A,
        ));
        ExchangeRequest::new(
            DnsRequest::new(message, DnsRequestOptions::default()),
            vec![],
        )
    }

    /// Validate what the server makes of the request.
    async fn validate(
        respond: impl Fn(Message) -> Message + Clone + Send + 'static,
    ) -> Result<(), DnsClientError> {
        let service = service_fn(move |request: ExchangeRequest| {
            let respond = respond.clone();
            async move {
                let (message, _) = request.request.into_parts();
                let mut response = message;
                response.metadata.message_type = MessageType::Response;
                Ok::<_, DnsClientError>(DnsResponse::from_message(respond(response)).unwrap())
            }
        });
        ResponseValidation::new(service)
            .call(request())
            .await
            .map(|_| ())
    }

    fn assert_invalid(result: Result<(), DnsClientError>) {
        match result {
            Err(error @ DnsClientError::InvalidResponse(_)) => {
                assert!(
                    error.is_transport_failure(),
                    "invalid responses are retried"
                );
            }
            other => panic!("expected an invalid response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn accepts_an_answer() {
        validate(|response| response).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_a_query() {
        assert_invalid(
            validate(|mut response| {
                response.metadata.message_type = MessageType::Query;
                response
            })
            .await,
        );
    }

    #[tokio::test]
    async fn rejects_the_wrong_id() {
        assert_invalid(
            validate(|mut response| {
                response.metadata.id = 78;
                response
            })
            .await,
        );
    }

    #[tokio::test]
    async fn rejects_the_wrong_opcode() {
        assert_invalid(
            validate(|mut response| {
                response.metadata.op_code = OpCode::Notify;
                response
            })
            .await,
        );
    }

    #[tokio::test]
    async fn rejects_a_different_question() {
        for change in [
            (|q: &mut Query| q.name = "other.example.com.".parse().unwrap()) as fn(&mut Query),
            |q| q.query_type = RecordType::AAAA,
            |q| q.query_class = walnut_proto::rr::DNSClass::CH,
        ] {
            assert_invalid(
                validate(move |mut response| {
                    change(&mut response.queries[0]);
                    response
                })
                .await,
            );
        }
    }

    #[tokio::test]
    async fn rejects_extra_questions() {
        assert_invalid(
            validate(|mut response| {
                let extra = response.queries[0].clone();
                response.queries.push(extra);
                response
            })
            .await,
        );
    }

    #[tokio::test]
    async fn the_case_of_the_name_does_not_matter_here() {
        validate(|mut response| {
            response.queries[0].name = "WWW.Example.COM.".parse().unwrap();
            response
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_bare_error_may_omit_the_question() {
        validate(|mut response| {
            response.queries.clear();
            response.metadata.response_code = ResponseCode::FormErr;
            response
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_missing_question_is_not_ok_otherwise() {
        // No error code.
        assert_invalid(
            validate(|mut response| {
                response.queries.clear();
                response
            })
            .await,
        );
        // An error code, but carrying data.
        assert_invalid(
            validate(|mut response| {
                response.queries.clear();
                response.metadata.response_code = ResponseCode::ServFail;
                response.answers.push(walnut_proto::rr::Record::from_rdata(
                    "www.example.com.".parse().unwrap(),
                    walnut_proto::rr::TimeToLive::from_secs(60),
                    walnut_proto::rr::RData::A(walnut_proto::rr::rdata::A::new(192, 0, 2, 1)),
                ));
                response
            })
            .await,
        );
    }

    #[tokio::test]
    async fn invalid_responses_are_counted_by_kind() {
        use crate::telemetry::{RESPONSES_INVALID, capture};
        let (_, metrics) = capture::record(async {
            let _ = validate(|mut response| {
                response.metadata.id = 1;
                response
            })
            .await;
            let _ = validate(|mut response| {
                response.metadata.id = 2;
                response
            })
            .await;
            let _ = validate(|mut response| {
                response.queries.clear();
                response
            })
            .await;
            validate(|response| response).await.unwrap();
        })
        .await;
        assert_eq!(
            metrics.counter(RESPONSES_INVALID, &[("reason", "id_mismatch")]),
            2
        );
        assert_eq!(
            metrics.counter(RESPONSES_INVALID, &[("reason", "no_question")]),
            1
        );
        assert_eq!(
            metrics.counter(RESPONSES_INVALID, &[("reason", "question_mismatch")]),
            0
        );
    }
}
