//! Bailiwick filtering: keeping a server to the zone it answers for.
//!
//! A server is trusted for the zone it is authoritative for, and no further.
//! A response which carries records for other names (a "poisoned" answer, or
//! just a misconfigured server) must not be believed about them, so those
//! records are dropped before anything downstream can cache them.
//!
//! This only applies when the request names a zone
//! ([`ExchangeRequest::zone`]); a stub or forwarder, whose upstream answers for
//! any name, leaves it unset and is untouched.
//!
//! What is kept, for a response from a server for zone `Z` to a query for `q`:
//!
//! - **Answer**: records at `q`, or at the names a CNAME chain from `q` leads
//!   to, which are at or below `Z`. A CNAME can lead out of the zone, but
//!   nothing about the name it leads to is believed: the resolver looks that up
//!   itself.
//! - **Authority**: records at or below `Z`. NS, SOA and DS records must also
//!   be at an ancestor of the name asked about, so a server for `com` can't
//!   hand over a delegation for an unrelated `evil.com`.
//! - **Additional**: records at or below `Z` which are named by a record kept
//!   above (an NS, MX or SRV target, a CNAME target). That is glue.

use crate::telemetry;
use ::metrics::counter;
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use tower::ServiceExt as _;
use walnut_proto::op::Message;
use walnut_proto::rr::{Name, RData, Record, RecordType};

use super::DnsClientError;
use super::exchange::ExchangeRequest;
use crate::messages::DnsResponse;

/// How many records were dropped from each section.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
    pub answers: usize,
    pub authorities: usize,
    pub additionals: usize,
}

impl Removed {
    pub fn total(&self) -> usize {
        self.answers + self.authorities + self.additionals
    }
}

/// The names a record's data points at, for deciding what glue is relevant.
fn targets(record: &Record) -> Option<&Name> {
    match record.rdata() {
        RData::NS(ns) => Some(&ns.0),
        RData::CNAME(cname) => Some(&cname.0),
        RData::MX(mx) => Some(&mx.exchange),
        RData::SRV(srv) => Some(&srv.target),
        _ => None,
    }
}

/// Drop everything in `message` which a server for `zone` has no business
/// saying in answer to a query for `qnames`.
pub fn scrub(zone: &Name, qnames: &[Name], message: &mut Message) -> Removed {
    let in_zone = |name: &Name| zone.zone_of(name);

    // The names the answer is about: the question, and wherever CNAMEs lead
    // from it. Only CNAMEs this server is entitled to say count.
    let mut chain: Vec<Name> = qnames.to_vec();
    loop {
        let before = chain.len();
        for record in &message.answers {
            if let RData::CNAME(cname) = record.rdata()
                && in_zone(record.name())
                && chain.contains(record.name())
                && !chain.contains(&cname.0)
            {
                chain.push(cname.0.clone());
            }
        }
        if chain.len() == before {
            break;
        }
    }

    let mut removed = Removed::default();

    let before = message.answers.len();
    message
        .answers
        .retain(|record| in_zone(record.name()) && chain.contains(record.name()));
    removed.answers = before - message.answers.len();

    let before = message.authorities.len();
    message.authorities.retain(|record| {
        in_zone(record.name())
            && match record.record_type() {
                RecordType::NS | RecordType::SOA | RecordType::DS => {
                    chain.iter().any(|name| record.name().zone_of(name))
                }
                _ => true,
            }
    });
    removed.authorities = before - message.authorities.len();

    let referenced: Vec<&Name> = message
        .answers
        .iter()
        .chain(&message.authorities)
        .filter_map(targets)
        .collect();
    let before = message.additionals.len();
    let kept: Vec<bool> = message
        .additionals
        .iter()
        .map(|record| in_zone(record.name()) && referenced.contains(&record.name()))
        .collect();
    let mut kept = kept.into_iter();
    message.additionals.retain(|_| kept.next().unwrap_or(false));
    removed.additionals = before - message.additionals.len();

    removed
}

#[derive(Debug, Clone, Default)]
pub struct BailiwickLayer;

impl BailiwickLayer {
    pub fn new() -> Self {
        Self
    }
}

impl<S> tower::Layer<S> for BailiwickLayer {
    type Service = Bailiwick<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Bailiwick::new(inner)
    }
}

/// Drops the records of a response which are outside the zone the request was
/// addressed to. Requests with no zone pass through untouched.
#[derive(Debug, Clone)]
pub struct Bailiwick<S> {
    inner: S,
}

impl<S> Bailiwick<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S> tower::Service<ExchangeRequest> for Bailiwick<S>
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

        let zone = request.zone.clone();
        let qnames: Vec<Name> = request
            .request
            .queries
            .iter()
            .map(|q| q.name.clone())
            .collect();

        Box::pin(async move {
            let response = inner.ready().await?.call(request).await?;
            let Some(zone) = zone else {
                return Ok(response);
            };

            // Work on a copy, so a response with nothing to remove is returned as it came.
            let mut message: Message = (*response).clone();
            let removed = scrub(&zone, &qnames, &mut message);
            if removed.total() == 0 {
                return Ok(response);
            }

            counter!(telemetry::BAILIWICK_VIOLATIONS).increment(1);
            for (section, count) in [
                ("answer", removed.answers),
                ("authority", removed.authorities),
                ("additional", removed.additionals),
            ] {
                if count > 0 {
                    counter!(telemetry::BAILIWICK_REMOVED, "section" => section)
                        .increment(count as u64);
                }
            }
            tracing::debug!(
                dns.zone = %zone,
                answers = removed.answers,
                authorities = removed.authorities,
                additionals = removed.additionals,
                "dropped records outside the bailiwick of the server"
            );
            Ok(DnsResponse::from_message(message)?)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{DnsRequest, DnsRequestOptions};
    use tower::{Service, service_fn};
    use walnut_proto::op::{MessageType, Query};
    use walnut_proto::rr::TimeToLive;
    use walnut_proto::rr::rdata::{A, CNAME, MX, NS};

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn a(owner: &str) -> Record {
        Record::from_rdata(
            name(owner),
            TimeToLive::from_secs(60),
            RData::A(A::new(192, 0, 2, 1)),
        )
    }

    fn ns(owner: &str, target: &str) -> Record {
        Record::from_rdata(
            name(owner),
            TimeToLive::from_secs(60),
            RData::NS(NS(name(target))),
        )
    }

    fn cname(owner: &str, target: &str) -> Record {
        Record::from_rdata(
            name(owner),
            TimeToLive::from_secs(60),
            RData::CNAME(CNAME(name(target))),
        )
    }

    fn mx(owner: &str, exchange: &str) -> Record {
        Record::from_rdata(
            name(owner),
            TimeToLive::from_secs(60),
            RData::MX(MX::new(10, name(exchange))),
        )
    }

    fn names(records: &[Record]) -> Vec<String> {
        records.iter().map(|r| r.name().to_string()).collect()
    }

    /// A response to `qname` with the given sections, scrubbed for `zone`.
    fn scrubbed(
        zone: &str,
        qname: &str,
        answers: Vec<Record>,
        authorities: Vec<Record>,
        additionals: Vec<Record>,
    ) -> (Message, Removed) {
        let mut message = Message::query();
        message.metadata.message_type = MessageType::Response;
        message.answers = answers;
        message.authorities = authorities;
        message.additionals = additionals;
        let removed = scrub(&name(zone), &[name(qname)], &mut message);
        (message, removed)
    }

    #[test]
    fn answers_in_the_zone_are_kept() {
        let (message, removed) = scrubbed(
            "example.com.",
            "www.example.com.",
            vec![a("www.example.com.")],
            vec![],
            vec![],
        );
        assert_eq!(names(&message.answers), ["www.example.com."]);
        assert_eq!(removed, Removed::default());
    }

    #[test]
    fn answers_outside_the_zone_or_about_other_names_are_dropped() {
        let (message, removed) = scrubbed(
            "example.com.",
            "www.example.com.",
            vec![
                a("www.example.com."),
                a("www.evil.net."),
                a("unrelated.example.com."),
            ],
            vec![],
            vec![],
        );
        assert_eq!(names(&message.answers), ["www.example.com."]);
        assert_eq!(removed.answers, 2);
    }

    #[test]
    fn cname_chains_are_followed_within_the_zone() {
        let (message, removed) = scrubbed(
            "example.com.",
            "a.example.com.",
            vec![
                cname("a.example.com.", "b.example.com."),
                cname("b.example.com.", "c.example.com."),
                a("c.example.com."),
            ],
            vec![],
            vec![],
        );
        assert_eq!(message.answers.len(), 3);
        assert_eq!(removed, Removed::default());
    }

    #[test]
    fn a_cname_may_leave_the_zone_but_what_it_leads_to_is_not_believed() {
        let (message, removed) = scrubbed(
            "example.com.",
            "a.example.com.",
            vec![
                cname("a.example.com.", "target.other.net."),
                a("target.other.net."),
            ],
            vec![],
            vec![],
        );
        assert_eq!(names(&message.answers), ["a.example.com."]);
        assert_eq!(removed.answers, 1);
    }

    #[test]
    fn a_cname_the_server_has_no_right_to_does_not_extend_the_chain() {
        // The CNAME is outside the zone, so its target never joins the chain.
        let (message, _) = scrubbed(
            "example.com.",
            "a.example.com.",
            vec![
                cname("elsewhere.net.", "b.example.com."),
                a("b.example.com."),
            ],
            vec![],
            vec![],
        );
        assert!(message.answers.is_empty());
    }

    #[test]
    fn referrals_must_be_for_ancestors_of_the_question() {
        let (message, removed) = scrubbed(
            "com.",
            "www.example.com.",
            vec![],
            vec![
                ns("example.com.", "ns1.example.com."),
                // In the zone `com.`, but nothing to do with www.example.com.
                ns("evil.com.", "ns1.evil.com."),
                // Not even in the zone.
                ns("example.net.", "ns1.example.net."),
            ],
            vec![],
        );
        assert_eq!(names(&message.authorities), ["example.com."]);
        assert_eq!(removed.authorities, 2);
    }

    #[test]
    fn other_authority_records_need_only_be_in_the_zone() {
        let (message, removed) = scrubbed(
            "example.com.",
            "missing.example.com.",
            vec![],
            vec![a("anything.example.com."), a("anything.evil.net.")],
            vec![],
        );
        assert_eq!(names(&message.authorities), ["anything.example.com."]);
        assert_eq!(removed.authorities, 1);
    }

    #[test]
    fn glue_is_kept_when_named_and_in_the_zone() {
        let (message, removed) = scrubbed(
            "com.",
            "www.example.com.",
            vec![],
            vec![
                ns("example.com.", "ns1.example.com."),
                ns("example.com.", "ns1.other.net."),
            ],
            vec![
                a("ns1.example.com."),
                // Named by an NS, but not in the zone: it has to be looked up.
                a("ns1.other.net."),
                // In the zone, but nothing refers to it.
                a("unreferenced.example.com."),
            ],
        );
        assert_eq!(names(&message.additionals), ["ns1.example.com."]);
        assert_eq!(removed.additionals, 2);
    }

    #[test]
    fn additional_records_for_answers_are_kept() {
        let (message, _) = scrubbed(
            "example.com.",
            "example.com.",
            vec![mx("example.com.", "mail.example.com.")],
            vec![],
            vec![a("mail.example.com."), a("other.example.com.")],
        );
        assert_eq!(names(&message.additionals), ["mail.example.com."]);
    }

    #[test]
    fn the_root_zone_contains_everything() {
        let (message, removed) = scrubbed(
            ".",
            "www.example.com.",
            vec![a("www.example.com.")],
            vec![ns("com.", "a.gtld-servers.net.")],
            vec![a("a.gtld-servers.net.")],
        );
        assert_eq!(removed, Removed::default());
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(message.additionals.len(), 1);
    }

    #[test]
    fn names_compare_without_regard_to_case() {
        let (message, removed) = scrubbed(
            "Example.COM.",
            "WWW.example.com.",
            vec![a("www.EXAMPLE.com.")],
            vec![],
            vec![],
        );
        assert_eq!(message.answers.len(), 1);
        assert_eq!(removed, Removed::default());
    }

    fn request(zone: Option<&str>) -> ExchangeRequest {
        let mut message = Message::query();
        message.add_query(Query::query(name("www.example.com."), RecordType::A));
        let request = ExchangeRequest::new(
            DnsRequest::new(message, DnsRequestOptions::default()),
            vec![],
        );
        match zone {
            Some(zone) => request.with_zone(name(zone)),
            None => request,
        }
    }

    /// A server which answers with a legitimate record and a stray one.
    fn poisoned_server() -> impl tower::Service<
        ExchangeRequest,
        Response = DnsResponse,
        Error = DnsClientError,
        Future = impl Future<Output = Result<DnsResponse, DnsClientError>> + Send,
    > + Clone
    + Send
    + 'static {
        service_fn(|request: ExchangeRequest| async move {
            let (mut message, _) = request.request.into_parts();
            message.metadata.message_type = MessageType::Response;
            message.answers = vec![a("www.example.com."), a("www.evil.net.")];
            Ok::<_, DnsClientError>(DnsResponse::from_message(message).unwrap())
        })
    }

    #[tokio::test]
    async fn the_layer_scrubs_when_the_request_names_a_zone() {
        let mut layer = Bailiwick::new(poisoned_server());
        let response = layer.call(request(Some("example.com."))).await.unwrap();
        assert_eq!(names(&response.answers), ["www.example.com."]);
    }

    #[tokio::test]
    async fn the_layer_leaves_zoneless_requests_alone() {
        let mut layer = Bailiwick::new(poisoned_server());
        let response = layer.call(request(None)).await.unwrap();
        assert_eq!(response.answers.len(), 2);
    }

    #[tokio::test]
    async fn violations_are_counted_by_section() {
        use crate::telemetry::{BAILIWICK_REMOVED, BAILIWICK_VIOLATIONS, capture};

        let reply = |answers: Vec<Record>, additionals: Vec<Record>| {
            service_fn(move |request: ExchangeRequest| {
                let (mut message, _) = request.request.into_parts();
                message.metadata.message_type = MessageType::Response;
                message.answers = answers.clone();
                message.additionals = additionals.clone();
                std::future::ready(Ok::<_, DnsClientError>(
                    DnsResponse::from_message(message).unwrap(),
                ))
            })
        };
        let ask = || {
            let mut message = Message::query();
            message.add_query(Query::query(
                name("www.example.com."),
                walnut_proto::rr::RecordType::A,
            ));
            ExchangeRequest::new(
                DnsRequest::new(message, DnsRequestOptions::default()),
                vec![],
            )
            .with_zone(name("example.com."))
        };

        let (_, metrics) = capture::record(async {
            // A clean answer.
            Bailiwick::new(reply(vec![a("www.example.com.")], vec![]))
                .call(ask())
                .await
                .unwrap();
            // An answer with a stranger's glue in it.
            Bailiwick::new(reply(
                vec![a("www.example.com.")],
                vec![a("evil.net."), a("worse.net.")],
            ))
            .call(ask())
            .await
            .unwrap();
        })
        .await;
        assert_eq!(metrics.counter(BAILIWICK_VIOLATIONS, &[]), 1);
        assert_eq!(
            metrics.counter(BAILIWICK_REMOVED, &[("section", "additional")]),
            2
        );
        assert_eq!(
            metrics.counter(BAILIWICK_REMOVED, &[("section", "answer")]),
            0
        );
    }
}
