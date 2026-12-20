//! 0x20 case randomization (draft-vixie-dnsext-dns0x20).
//!
//! A request which asks for it ([`DnsRequestOptions::case_randomization`])
//! has the case of its query name randomized. A well behaved server echoes
//! the name back exactly, so a response which does not is suspect: the
//! attacker who forged it had to guess the case as well as the ID and port.
//!
//! [`DnsRequestOptions::case_randomization`]: crate::messages::DnsRequestOptions::case_randomization

use crate::telemetry;
use ::metrics::counter;
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use serde::Deserialize;
use tower::ServiceExt as _;
use walnut_proto::rr::Name;

use super::DnsClientError;
use super::exchange::ExchangeRequest;
use super::nameserver::TransportFilter;
use crate::messages::DnsResponse;

/// What to do with a response which did not preserve the case of the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseMismatch {
    /// Ask again over a stream transport, and accept that answer whatever its
    /// case: a stream can't be spoofed off-path, and this copes with servers
    /// which don't preserve case at all. If there is no stream transport, this
    /// is an error.
    #[default]
    RetryTcp,

    /// Fail the request.
    Fail,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CaseConfig {
    pub on_mismatch: CaseMismatch,
}

impl CaseConfig {
    pub fn new(on_mismatch: CaseMismatch) -> Self {
        Self { on_mismatch }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CaseRandomizationLayer {
    config: CaseConfig,
}

impl CaseRandomizationLayer {
    pub fn new(config: CaseConfig) -> Self {
        Self { config }
    }
}

impl<S> tower::Layer<S> for CaseRandomizationLayer {
    type Service = CaseRandomization<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CaseRandomization::new(inner, self.config)
    }
}

/// Randomizes the case of query names, and checks that responses preserve it.
/// Requests which don't ask for randomization pass through untouched.
#[derive(Debug, Clone)]
pub struct CaseRandomization<S> {
    inner: S,
    config: CaseConfig,
}

impl<S> CaseRandomization<S> {
    pub fn new(inner: S, config: CaseConfig) -> Self {
        Self { inner, config }
    }
}

/// Does the response echo the question exactly, case included?
fn question_matches(response: &DnsResponse, sent: &[Name]) -> bool {
    response.queries.len() == sent.len()
        && response
            .queries
            .iter()
            .zip(sent)
            .all(|(query, name)| query.name.eq_case(name))
}

fn mismatch(response: &DnsResponse, sent: &[Name]) -> DnsClientError {
    let names = |names: &mut dyn Iterator<Item = &Name>| {
        let names: Vec<String> = names.map(|name| name.to_string()).collect();
        if names.is_empty() {
            "<none>".to_string()
        } else {
            names.join(", ")
        }
    };
    DnsClientError::CaseMismatch {
        sent: names(&mut sent.iter()),
        received: names(&mut response.queries.iter().map(|query| &query.name)),
    }
}

/// Put the case of the original query back on names which are the randomized ones.
fn restore(
    response: DnsResponse,
    sent: &[Name],
    original: &[Name],
) -> Result<DnsResponse, DnsClientError> {
    // A server compresses the names in its answer against the question, so the tail of a name
    // (`example.org.` in the SOA owner, or in `ns1.example.org.`) comes back spelled like the
    // randomized question. Whatever tail a name shares with a sent name gets the caller's case.
    let restore = |name: &mut Name| {
        let labels: Vec<&[u8]> = name.iter().collect();
        let best = sent
            .iter()
            .zip(original)
            .map(|(sent, original)| {
                let shared = labels
                    .iter()
                    .rev()
                    .zip(sent.iter().collect::<Vec<_>>().iter().rev())
                    .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
                    .count();
                (shared, original)
            })
            .max_by_key(|(shared, _)| *shared);
        let Some((shared @ 1.., original)) = best else {
            return;
        };

        let original: Vec<&[u8]> = original.iter().collect();
        let kept = labels.len() - shared;
        let restored = labels[..kept]
            .iter()
            .chain(&original[original.len() - shared..])
            .copied();
        if let Ok(restored) = Name::from_labels(restored) {
            *name = restored;
        }
    };

    let mut message = response.into_message();
    message
        .queries
        .iter_mut()
        .for_each(|q| restore(&mut q.name));
    message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
        .for_each(|record| {
            restore(&mut record.name_labels);
            record.rdata.map_names(restore);
        });
    Ok(DnsResponse::from_message(message)?)
}

impl<S> tower::Service<ExchangeRequest> for CaseRandomization<S>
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
        let on_mismatch = self.config.on_mismatch;

        Box::pin(async move {
            if !request.request.options().case_randomization || request.request.queries.is_empty() {
                return inner.ready().await?.call(request).await;
            }

            let original: Vec<Name> = request
                .request
                .queries
                .iter()
                .map(|q| q.name.clone())
                .collect();

            let mut sent = request;
            sent.request
                .queries
                .iter_mut()
                .for_each(|q| q.name.randomize_label_case());
            let randomized: Vec<Name> = sent
                .request
                .queries
                .iter()
                .map(|q| q.name.clone())
                .collect();

            let response = inner.ready().await?.call(sent.clone()).await?;
            if question_matches(&response, &randomized) {
                return restore(response, &randomized, &original);
            }

            let error = mismatch(&response, &randomized);
            // Servers which do not preserve case are common; the metric says how common.
            match on_mismatch {
                CaseMismatch::Fail => {
                    counter!(telemetry::CASE_MISMATCH, "action" => "fail").increment(1);
                    Err(error)
                }
                CaseMismatch::RetryTcp => {
                    counter!(telemetry::CASE_MISMATCH, "action" => "retry_tcp").increment(1);
                    tracing::debug!(%error, "response did not preserve query case, retrying over a stream");
                    let retry = sent.with_transports(TransportFilter::StreamOnly);
                    match inner.ready().await?.call(retry).await {
                        Ok(response) => restore(response, &randomized, &original),
                        Err(DnsClientError::Unavailable(_)) => Err(error),
                        Err(other) => Err(other),
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{DnsRequest, DnsRequestOptions};
    use parking_lot::Mutex;
    use std::sync::Arc;
    use tower::{Service, service_fn};
    use walnut_proto::op::{Message, MessageType, Query};
    use walnut_proto::rr::RecordType;

    /// Long enough that the randomized name is all but certain to differ from lowercase.
    const NAME: &str = "averyveryverylongsubdomain.example.com.";

    fn request(randomize: bool) -> ExchangeRequest {
        let mut message = Message::query();
        message.add_query(Query::query(NAME.parse().unwrap(), RecordType::A));
        let options = DnsRequestOptions {
            case_randomization: randomize,
            ..Default::default()
        };
        ExchangeRequest::new(DnsRequest::new(message, options), vec![])
    }

    type Seen = Arc<Mutex<Vec<(String, TransportFilter)>>>;

    /// A server which echoes the question, lowercased if `lowercase` says so for the request.
    fn server(
        lowercase: fn(TransportFilter) -> bool,
        unavailable_on_stream: bool,
    ) -> (
        impl tower::Service<
            ExchangeRequest,
            Response = DnsResponse,
            Error = DnsClientError,
            Future = impl Future<Output = Result<DnsResponse, DnsClientError>> + Send,
        > + Clone
        + Send
        + 'static,
        Seen,
    ) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let service = service_fn(move |request: ExchangeRequest| {
            let log = log.clone();
            async move {
                let transports = request.transports;
                let (mut message, _) = request.request.into_parts();
                log.lock()
                    .push((message.queries[0].name.to_string(), transports));
                if unavailable_on_stream && transports == TransportFilter::StreamOnly {
                    return Err(DnsClientError::Unavailable("no streams".into()));
                }
                message.metadata.message_type = MessageType::Response;
                if lowercase(transports) {
                    for query in &mut message.queries {
                        query.name = query.name.to_lowercase();
                    }
                }
                Ok(DnsResponse::from_message(message).unwrap())
            }
        });
        (service, seen)
    }

    fn original() -> Name {
        NAME.parse().unwrap()
    }

    #[tokio::test]
    async fn requests_which_do_not_ask_are_untouched() {
        let (service, seen) = server(|_| false, false);
        let mut layer = CaseRandomization::new(service, CaseConfig::default());
        let response = layer.call(request(false)).await.unwrap();

        assert!(response.queries[0].name.eq_case(&original()));
        assert_eq!(seen.lock().len(), 1);
        assert!(seen.lock()[0].0 == NAME);
    }

    #[tokio::test]
    async fn randomizes_and_restores_the_case() {
        let (service, seen) = server(|_| false, false);
        let mut layer = CaseRandomization::new(service, CaseConfig::default());
        let response = layer.call(request(true)).await.unwrap();

        // The server saw a different case, but the caller gets its own back.
        assert_ne!(seen.lock()[0].0, NAME);
        assert!(seen.lock()[0].0.eq_ignore_ascii_case(NAME));
        assert!(response.queries[0].name.eq_case(&original()));
        assert_eq!(seen.lock().len(), 1);
    }

    #[test]
    fn restores_the_case_of_names_which_are_parents_of_the_question() {
        use walnut_proto::rr::{RData, Record, rdata::A};

        let original = vec![original()];
        let mut sent = original[0].clone();
        sent.randomize_label_case();

        // The owner of a record in the zone above the question, as compression would spell it:
        // like the question, not like the name the caller asked for.
        let apex = sent.trim_to(2);
        let unrelated: Name = "OtHeR.net.".parse().unwrap();

        let mut message = Message::query();
        message.metadata.message_type = MessageType::Response;
        message.add_query(Query::query(sent.clone(), RecordType::A));
        message.add_answer(Record::from_rdata(
            sent.clone(),
            300.into(),
            RData::A(A::new(192, 0, 2, 1)),
        ));
        message.add_authority(Record::from_rdata(
            apex,
            300.into(),
            RData::A(A::new(192, 0, 2, 2)),
        ));
        message.add_authority(Record::from_rdata(
            unrelated.clone(),
            300.into(),
            RData::A(A::new(192, 0, 2, 3)),
        ));

        let response = restore(
            DnsResponse::from_message(message).unwrap(),
            &[sent],
            &original,
        )
        .unwrap();

        assert!(response.queries[0].name.eq_case(&original[0]));
        assert!(response.answers[0].name().eq_case(&original[0]));
        assert!(
            response.authorities[0]
                .name()
                .eq_case(&"example.com.".parse().unwrap())
        );
        // Names which are not related to the question are left as they were sent.
        assert!(response.authorities[1].name().eq_case(&unrelated));
    }

    #[test]
    fn restores_the_case_of_names_inside_record_data() {
        use walnut_proto::rr::rdata::{CNAME, MX, NS, SOA};
        use walnut_proto::rr::{RData, Record};

        let original = vec![original()];
        let mut sent = original[0].clone();
        sent.randomize_label_case();
        // In the zone of the question, but not the question itself.
        let host = |label: &str| -> Name {
            Name::from_labels([label.as_bytes()])
                .unwrap()
                .append_name(&sent.trim_to(2))
                .unwrap()
        };

        let mut message = Message::query();
        message.metadata.message_type = MessageType::Response;
        message.add_query(Query::query(sent.clone(), RecordType::A));
        for rdata in [
            RData::NS(NS(host("ns1"))),
            RData::CNAME(CNAME(host("target"))),
            RData::MX(MX::new(10, host("mail"))),
            RData::SOA(SOA::new(host("ns1"), host("hostmaster"), 1, 2, 3, 4, 5)),
        ] {
            message.add_authority(Record::from_rdata(sent.trim_to(2), 300.into(), rdata));
        }

        let response = restore(
            DnsResponse::from_message(message).unwrap(),
            &[sent],
            &original,
        )
        .unwrap();

        let zone: Name = "example.com.".parse().unwrap();
        let mut names = Vec::new();
        for record in &response.authorities {
            let mut rdata = record.rdata().clone();
            rdata.map_names(|name| names.push(name.clone()));
        }
        assert_eq!(names.len(), 5);
        for name in names {
            // The label we made up has its own case; the zone it is in is the caller's.
            assert!(
                name.base_name().eq_case(&zone),
                "{name} is not in {zone} with the caller's case"
            );
        }
    }

    #[tokio::test]
    async fn mismatch_retries_over_a_stream_by_default() {
        // The server lowercases everything, so the first answer is suspect.
        let (service, seen) = server(|_| true, false);
        let mut layer = CaseRandomization::new(service, CaseConfig::default());
        let response = layer.call(request(true)).await.unwrap();

        let seen = seen.lock();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].1, TransportFilter::Any);
        assert_eq!(seen[1].1, TransportFilter::StreamOnly);
        // The stream answer is accepted whatever its case, and the caller's is restored.
        assert!(response.queries[0].name.eq_case(&original()));
    }

    #[tokio::test]
    async fn mismatch_can_fail() {
        let (service, seen) = server(|_| true, false);
        let mut layer = CaseRandomization::new(service, CaseConfig::new(CaseMismatch::Fail));
        let error = layer.call(request(true)).await.unwrap_err();

        assert!(
            matches!(error, DnsClientError::CaseMismatch { .. }),
            "{error:?}"
        );
        assert_eq!(seen.lock().len(), 1);
    }

    #[tokio::test]
    async fn no_stream_transport_is_a_mismatch_error() {
        let (service, seen) = server(|_| true, true);
        let mut layer = CaseRandomization::new(service, CaseConfig::default());
        let error = layer.call(request(true)).await.unwrap_err();

        assert!(
            matches!(error, DnsClientError::CaseMismatch { .. }),
            "{error:?}"
        );
        assert_eq!(seen.lock().len(), 2);
    }

    #[test]
    fn config_defaults_to_retrying_over_tcp() {
        assert_eq!(CaseConfig::default().on_mismatch, CaseMismatch::RetryTcp);

        let config: CaseConfig = toml_edit::de::from_str(r#"on_mismatch = "fail""#).unwrap();
        assert_eq!(config.on_mismatch, CaseMismatch::Fail);
        let config: CaseConfig = toml_edit::de::from_str(r#"on_mismatch = "retry_tcp""#).unwrap();
        assert_eq!(config.on_mismatch, CaseMismatch::RetryTcp);
        let config: CaseConfig = toml_edit::de::from_str("").unwrap();
        assert_eq!(config, CaseConfig::default());
    }

    #[tokio::test]
    async fn mismatches_are_counted_by_action() {
        use crate::telemetry::{CASE_MISMATCH, capture};
        let (_, metrics) = capture::record(async {
            let (service, _) = server(|_| true, false);
            let mut layer = CaseRandomization::new(service, CaseConfig::default());
            layer.call(request(true)).await.unwrap();

            let (service, _) = server(|_| true, false);
            let mut layer = CaseRandomization::new(service, CaseConfig::new(CaseMismatch::Fail));
            layer.call(request(true)).await.unwrap_err();

            // A server which preserves case is not a mismatch.
            let (service, _) = server(|_| false, false);
            let mut layer = CaseRandomization::new(service, CaseConfig::default());
            layer.call(request(true)).await.unwrap();
        })
        .await;
        assert_eq!(
            metrics.counter(CASE_MISMATCH, &[("action", "retry_tcp")]),
            1
        );
        assert_eq!(metrics.counter(CASE_MISMATCH, &[("action", "fail")]), 1);
    }
}
