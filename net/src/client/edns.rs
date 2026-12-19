//! The client side of EDNS (RFC 6891): advertising what we can receive.
//!
//! This is the counterpart of `services::edns`, which is the *server* side
//! (reading a client's OPT and answering it). The two share their bounds (a
//! 512 byte floor, and the largest datagram the codec will accept) but not
//! their logic.

use std::task::{Context, Poll};

use walnut_proto::op::Edns;

use super::exchange::ExchangeRequest;
use crate::codec::MAX_RECEIVE_BUFFER_SIZE;

/// The payload size advertised when none is configured.
pub const DEFAULT_MAX_PAYLOAD: u16 = 2048;

/// Adds an OPT record to outgoing requests which ask for EDNS
/// ([`DnsRequestOptions::use_edns`](crate::messages::DnsRequestOptions::use_edns)).
///
/// The advertised UDP payload is the configured size, bounded below by 512
/// and above by what the codec can receive. The DO bit follows the request's
/// options. A request which already carries an OPT keeps its own version and
/// flags, but still has its payload size set.
#[derive(Debug, Clone)]
pub struct EdnsRequestLayer {
    max_payload: u16,
}

impl EdnsRequestLayer {
    pub fn new() -> Self {
        Self::with_max_payload(DEFAULT_MAX_PAYLOAD)
    }

    pub fn with_max_payload(max_payload: u16) -> Self {
        Self {
            max_payload: max_payload.clamp(512, MAX_RECEIVE_BUFFER_SIZE as u16),
        }
    }

    pub fn max_payload(&self) -> u16 {
        self.max_payload
    }
}

impl Default for EdnsRequestLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> tower::Layer<S> for EdnsRequestLayer {
    type Service = EdnsRequest<S>;

    fn layer(&self, inner: S) -> Self::Service {
        EdnsRequest {
            inner,
            max_payload: self.max_payload,
        }
    }
}

#[derive(Debug, Clone)]
pub struct EdnsRequest<S> {
    inner: S,
    max_payload: u16,
}

impl<S> EdnsRequest<S> {
    pub fn new(inner: S, max_payload: u16) -> Self {
        tower::Layer::layer(&EdnsRequestLayer::with_max_payload(max_payload), inner)
    }
}

impl<S> tower::Service<ExchangeRequest> for EdnsRequest<S>
where
    S: tower::Service<ExchangeRequest>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: ExchangeRequest) -> Self::Future {
        let options = request.request.options().clone();
        if options.use_edns {
            request
                .request
                .edns
                .get_or_insert_with(|| {
                    let mut edns = Edns::new();
                    edns.set_version(0)
                        .set_dnssec_ok(options.edns_set_dnssec_ok);
                    edns
                })
                .set_max_payload(self.max_payload);
        }
        self.inner.call(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{DnsRequest, DnsRequestOptions};
    use tower::{Layer, Service, ServiceExt, service_fn};
    use walnut_proto::op::Message;

    /// What the inner service receives.
    async fn sent(layer: EdnsRequestLayer, request: DnsRequest) -> Message {
        let mut service = layer.layer(service_fn(|request: ExchangeRequest| async move {
            Ok::<_, std::convert::Infallible>(request.request.into_parts().0)
        }));
        service
            .ready()
            .await
            .unwrap()
            .call(ExchangeRequest::new(request, vec![]))
            .await
            .unwrap()
    }

    fn request(options: DnsRequestOptions) -> DnsRequest {
        DnsRequest::new(Message::query(), options)
    }

    #[tokio::test]
    async fn no_edns_unless_requested() {
        let message = sent(EdnsRequestLayer::new(), request(Default::default())).await;
        assert!(message.edns.is_none());
    }

    #[tokio::test]
    async fn adds_opt_with_payload_and_do_bit() {
        let options = DnsRequestOptions {
            use_edns: true,
            edns_set_dnssec_ok: true,
            ..Default::default()
        };
        let message = sent(EdnsRequestLayer::with_max_payload(1232), request(options)).await;
        let edns = message.edns.expect("OPT added");
        assert_eq!(edns.max_payload(), 1232);
        assert_eq!(edns.version(), 0);
        assert!(edns.flags().dnssec_ok);
    }

    #[tokio::test]
    async fn payload_is_bounded() {
        let options = DnsRequestOptions {
            use_edns: true,
            ..Default::default()
        };
        let low = sent(
            EdnsRequestLayer::with_max_payload(0),
            request(options.clone()),
        )
        .await;
        assert_eq!(low.edns.unwrap().max_payload(), 512);

        let high = sent(
            EdnsRequestLayer::with_max_payload(u16::MAX),
            request(options),
        )
        .await;
        assert_eq!(
            high.edns.unwrap().max_payload(),
            MAX_RECEIVE_BUFFER_SIZE as u16
        );
    }

    #[tokio::test]
    async fn existing_opt_keeps_its_flags() {
        let mut message = Message::query();
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true).set_max_payload(600);
        message.set_edns(edns);

        let options = DnsRequestOptions {
            use_edns: true,
            edns_set_dnssec_ok: false,
            ..Default::default()
        };
        let sent = sent(
            EdnsRequestLayer::with_max_payload(1232),
            DnsRequest::new(message, options),
        )
        .await;
        let edns = sent.edns.unwrap();
        assert!(edns.flags().dnssec_ok);
        assert_eq!(edns.max_payload(), 1232);
    }
}
