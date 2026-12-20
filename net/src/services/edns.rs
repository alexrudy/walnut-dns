use crate::codec::MAX_RECEIVE_BUFFER_SIZE;
use walnut_proto::op::{Edns, Metadata, ResponseCode};

use walnut_proto::op::Message;

/// Middleware which handles Edns validation and response.
#[derive(Debug, Clone)]
pub struct EdnsMiddleware<S> {
    service: S,
    max_payload: u16,
}

impl<S> EdnsMiddleware<S> {
    pub fn new(service: S) -> Self {
        Self::with_max_payload(service, MAX_RECEIVE_BUFFER_SIZE as u16)
    }

    /// Create the middleware, advertising `max_payload` as the largest UDP
    /// payload this server will send or accept.
    pub fn with_max_payload(service: S, max_payload: u16) -> Self {
        Self {
            service,
            max_payload: max_payload.max(512),
        }
    }

    // The error is the response to send, so it is a whole message.
    #[allow(clippy::result_large_err)]
    fn handle_edns(&self, request: &Message) -> Result<Option<Edns>, Message> {
        if let Some(req_edns) = request.edns.as_ref() {
            let mut response = Message::query();
            response.add_queries(request.queries.iter().cloned());
            let mut response_header = Metadata::response_from_request(&request.metadata);
            let mut resp_edns: Edns = Edns::new();

            // check our version against the request
            // TODO: what version are we?
            let our_version = 0;
            // Echo the client's DO bit, and negotiate the payload size: the client's
            // advertised size, bounded by what this server is willing to send.
            resp_edns.set_dnssec_ok(req_edns.flags().dnssec_ok);
            resp_edns.set_max_payload(req_edns.max_payload().clamp(512, self.max_payload));
            resp_edns.set_version(our_version);

            if req_edns.version() > our_version {
                // The client chose this; answering BADVERS is the whole response.
                tracing::debug!(
                    ours = our_version,
                    theirs = req_edns.version(),
                    "request edns version is newer than ours"
                );
                response_header.response_code = ResponseCode::BADVERS;
                resp_edns.set_rcode_high(ResponseCode::BADVERS.high());
                response.set_edns(resp_edns);
                response.metadata = response_header;

                return Err(response);
            }
            Ok(Some(resp_edns))
        } else {
            Ok(None)
        }
    }
}

impl<S> tower::Service<Message> for EdnsMiddleware<S>
where
    S: tower::Service<Message, Response = Message>,
{
    type Response = Message;

    type Error = S::Error;

    type Future = self::future::EdnsMiddlewareFuture<S::Future>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        let edns = match self.handle_edns(&req) {
            Err(message) => return self::future::EdnsMiddlewareFuture::ready(message),
            Ok(edns) => edns,
        };

        let future = self.service.call(req);
        self::future::EdnsMiddlewareFuture::future(future, edns)
    }
}

#[derive(Debug, Clone)]
pub struct EdnsLayer {
    max_payload: u16,
}

impl EdnsLayer {
    pub fn new() -> Self {
        Self {
            max_payload: MAX_RECEIVE_BUFFER_SIZE as u16,
        }
    }

    /// Set the largest UDP payload size advertised to clients.
    pub fn with_max_payload(mut self, max_payload: u16) -> Self {
        self.max_payload = max_payload.max(512);
        self
    }
}

impl Default for EdnsLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> tower::Layer<S> for EdnsLayer {
    type Service = EdnsMiddleware<S>;

    fn layer(&self, service: S) -> Self::Service {
        EdnsMiddleware::with_max_payload(service, self.max_payload)
    }
}

mod future {

    use std::pin::Pin;
    use std::task::{Poll, ready};

    use pin_project::pin_project;
    use walnut_proto::op::Edns;

    use walnut_proto::op::Message;

    #[pin_project(project = StateProj)]
    enum State<F> {
        Future {
            #[pin]
            future: F,
            edns: Option<Edns>,
        },
        Ready(Option<Message>),
    }

    #[pin_project]
    pub struct EdnsMiddlewareFuture<F> {
        #[pin]
        state: State<F>,
    }

    impl<F> EdnsMiddlewareFuture<F> {
        pub(super) fn ready(response: Message) -> Self {
            Self {
                state: State::Ready(Some(response)),
            }
        }

        pub(super) fn future(future: F, edns: Option<Edns>) -> Self {
            Self {
                state: State::Future { future, edns },
            }
        }
    }

    impl<F, E> Future for EdnsMiddlewareFuture<F>
    where
        F: Future<Output = Result<Message, E>>,
    {
        type Output = Result<Message, E>;

        fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
            let state = self.project().state;
            match state.project() {
                StateProj::Future { future, edns } => {
                    let mut response = ready!(future.poll(cx))?;
                    if let Some(edns) = edns.take() {
                        response.set_edns(edns);
                    };
                    Poll::Ready(Ok(response))
                }
                StateProj::Ready(message) => {
                    Poll::Ready(Ok(message.take().expect("future polled after completion")))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use walnut_proto::op::{Edns, Message, ResponseCode};

    use super::*;

    fn request(version: u8, payload: u16, dnssec_ok: bool) -> Message {
        let mut message = Message::query();
        let mut edns = Edns::new();
        edns.set_version(version);
        edns.set_max_payload(payload);
        edns.set_dnssec_ok(dnssec_ok);
        message.set_edns(edns);
        message
    }

    fn negotiate(request: &Message) -> Edns {
        EdnsMiddleware::new(())
            .handle_edns(request)
            .expect("no error")
            .expect("edns present")
    }

    #[test]
    fn no_edns_in_request_means_none_in_response() {
        assert!(
            EdnsMiddleware::new(())
                .handle_edns(&Message::query())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn payload_is_bounded_by_server_limit() {
        let edns = negotiate(&request(0, 65_000, false));
        assert_eq!(edns.max_payload(), MAX_RECEIVE_BUFFER_SIZE as u16);

        let edns = negotiate(&request(0, 1232, false));
        assert_eq!(edns.max_payload(), 1232);

        // Values below 512 are treated as 512 (RFC 6891 6.2.3).
        let edns = negotiate(&request(0, 100, false));
        assert_eq!(edns.max_payload(), 512);
    }

    #[test]
    fn dnssec_ok_mirrors_request() {
        assert!(negotiate(&request(0, 1232, true)).flags().dnssec_ok);
        assert!(!negotiate(&request(0, 1232, false)).flags().dnssec_ok);
    }

    #[test]
    fn unknown_version_is_badvers() {
        let response = EdnsMiddleware::new(())
            .handle_edns(&request(1, 1232, false))
            .expect_err("must reject version 1");
        let edns = response.edns.as_ref().expect("BADVERS carries an OPT");
        assert_eq!(edns.rcode_high(), ResponseCode::BADVERS.high());
        assert_eq!(edns.version(), 0);
    }
}
