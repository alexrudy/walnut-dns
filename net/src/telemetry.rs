//! Metrics emitted by walnut-dns.
//!
//! The crate reports through the [`metrics`](::metrics) facade, so it costs next to
//! nothing until the embedding program installs a recorder (the `walnut-server`
//! binary installs a Prometheus one). Names are constants here so that code,
//! tests and documentation agree; [`describe`] registers help text and units.
//!
//! Conventions:
//!
//! * Names start with `walnut_`; counters end in `_total`, durations are in
//!   seconds and end in `_seconds`.
//! * Labels are small, fixed sets of `&'static str`. **No label ever holds a
//!   name or an address**: the internet is an unbounded source of both, and
//!   they would exhaust the recorder's memory. Per-server or per-name detail
//!   belongs in logs.
//!
//! `docs/observability.md` lists every metric with the question it answers.

use metrics::{Unit, describe_counter, describe_gauge, describe_histogram};

use crate::messages::Protocol;

// -- Resolutions ------------------------------------------------------------

/// Completed resolutions. Label `result`: `answer`, `nodata`, `nxdomain`, `servfail`.
pub const RESOLUTIONS: &str = "walnut_resolutions_total";
/// Why a resolution failed. Label `reason`: `deadline`, `budget`, `referrals`,
/// `no_servers`, `unreachable`.
pub const RESOLUTION_FAILURES: &str = "walnut_resolution_failures_total";
/// Wall time of a resolution.
pub const RESOLUTION_SECONDS: &str = "walnut_resolution_seconds";
/// Upstream queries sent for one resolution.
pub const RESOLUTION_QUERIES: &str = "walnut_resolution_upstream_queries";
/// Referrals followed in one resolution.
pub const RESOLUTION_REFERRALS: &str = "walnut_resolution_referrals";
/// Where resolution started. Label `from`: `cache` or `roots`.
pub const RESOLUTION_START: &str = "walnut_resolution_start_total";
/// Replies from authoritative servers, by what they meant. Label `outcome`:
/// `answer`, `negative`, `referral`, `continue`, `fallback`, `lame_rcode`,
/// `lame_unhelpful`, `lame_malformed`, `transport_error`.
pub const UPSTREAM_REPLIES: &str = "walnut_upstream_replies_total";
/// Lookups of glue-less nameserver addresses. Label `result`: `found`,
/// `empty`, `error`, `skipped_in_zone`.
pub const NS_ADDR: &str = "walnut_ns_addr_total";
/// QNAME minimisation events. Label `event`: `shortened`, `continue`,
/// `fallback_nxdomain`, `fallback_unexpected`, `fallback_failed`, `cutoff`.
pub const MINIMISATION: &str = "walnut_qname_minimisation_total";
/// Joined identical resolutions. Label `role`: `leader`, `joined`, `bypassed`.
pub const COALESCE: &str = "walnut_coalesce_total";

// -- Wire -------------------------------------------------------------------

/// One try at one nameserver over one transport. Labels `transport`
/// (`udp`, `tcp`, `tls`, `https`) and `outcome` (`ok`, `truncated`, `timeout`, `error`).
pub const NAMESERVER_ATTEMPTS: &str = "walnut_nameserver_attempts_total";
/// Time of such a try. Same labels.
pub const NAMESERVER_ATTEMPT_SECONDS: &str = "walnut_nameserver_attempt_seconds";
/// One exchange with a zone's servers, retries included. Label `outcome`:
/// `ok`, `timeout`, `error`.
pub const EXCHANGES: &str = "walnut_exchanges_total";
/// Time of an exchange, retries included.
pub const EXCHANGE_SECONDS: &str = "walnut_exchange_seconds";
/// Tries used by an exchange (1 means the first try worked).
pub const EXCHANGE_TRIES: &str = "walnut_exchange_tries";
/// Replies thrown away as invalid. Label `reason`: `wrong_source`,
/// `not_response`, `id_mismatch`, `opcode_mismatch`, `no_question`,
/// `question_mismatch`.
pub const RESPONSES_INVALID: &str = "walnut_responses_invalid_total";
/// Replies which did not preserve 0x20 case. Label `action`: `retry_tcp`, `fail`.
pub const CASE_MISMATCH: &str = "walnut_case_mismatch_total";
/// Replies carrying records outside the server's bailiwick. Counts replies.
pub const BAILIWICK_VIOLATIONS: &str = "walnut_bailiwick_violations_total";
/// Records removed for being outside the bailiwick. Label `section`:
/// `answer`, `authority`, `additional`.
pub const BAILIWICK_REMOVED: &str = "walnut_bailiwick_removed_records_total";

/// Nameservers currently remembered.
pub const REGISTRY_SIZE: &str = "walnut_registry_nameservers";
/// Nameservers dropped to stay within capacity.
pub const REGISTRY_EVICTIONS: &str = "walnut_registry_evictions_total";

// -- Caches -----------------------------------------------------------------

/// Cache lookups. Labels `cache` (`answer`, `delegation`) and `result`
/// (`hit`, `miss`, `error`).
pub const CACHE_LOOKUPS: &str = "walnut_cache_lookups_total";
/// Time spent in a SQLite cache operation. Labels `cache` and `op`
/// (`get`, `insert`, `cleanup`).
pub const CACHE_OPERATION_SECONDS: &str = "walnut_cache_operation_seconds";
/// Time spent waiting for a SQLite connection. With a single shared
/// connection this is time blocked on its lock, so it measures contention.
pub const SQLITE_WAIT_SECONDS: &str = "walnut_sqlite_connection_wait_seconds";
/// Failed cache cleanups. Label `cache`.
pub const CLEANUP_FAILURES: &str = "walnut_cache_cleanup_failures_total";

// -- Server -----------------------------------------------------------------

/// Responses sent to clients. Label `rcode`: the response code, as text.
pub const SERVER_RESPONSES: &str = "walnut_server_responses_total";
/// Requests which got no response at all (the connection-level failures
/// `response_code_for_error` cannot answer).
pub const SERVER_UNANSWERED: &str = "walnut_server_unanswered_total";
/// Requests seen by the recursion gate. Labels `client` (`allowed`, `denied`)
/// and `rd` (`set`, `clear`).
pub const RECURSION_REQUESTS: &str = "walnut_recursion_requests_total";
/// What the recursive fallback did. Label `result`: `local`, `recursed`,
/// `refused`, `error`.
pub const RECURSIVE_FALLBACK: &str = "walnut_recursive_fallback_total";
/// Things a server limit turned away. Labels `limit` (`rate`, `recursions`,
/// `connections`, `connections_per_client`) and `transport`.
pub const SERVER_LIMITED: &str = "walnut_server_limited_total";

/// When the first signature of a signed zone runs out, in seconds since 1970. Label
/// `zone`. Alert when this gets close to the current time.
pub const DNSSEC_SIGNATURE_EXPIRY: &str = "walnut_dnssec_signature_expiry_seconds";
/// Zones signed by the schedule. Labels `zone` and `result`: `ok`, `error`.
pub const DNSSEC_SIGNINGS: &str = "walnut_dnssec_signings_total";

/// The label for a transport.
pub(crate) fn transport(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        #[cfg(feature = "tls")]
        Protocol::Tls => "tls",
        #[cfg(feature = "http")]
        Protocol::Https => "https",
    }
}

/// Records how long a cache operation took, when dropped. Early returns and
/// errors are timed too.
pub(crate) struct OpTimer {
    cache: &'static str,
    op: &'static str,
    started: std::time::Instant,
}

impl OpTimer {
    pub(crate) fn start(cache: &'static str, op: &'static str) -> Self {
        Self {
            cache,
            op,
            started: std::time::Instant::now(),
        }
    }
}

impl Drop for OpTimer {
    fn drop(&mut self) {
        metrics::histogram!(CACHE_OPERATION_SECONDS, "cache" => self.cache, "op" => self.op)
            .record(self.started.elapsed().as_secs_f64());
    }
}

/// Bucket boundaries (seconds) suited to the `_seconds` metrics here.
pub const SECONDS_BUCKETS: &[f64] = &[
    0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0,
];

/// Bucket boundaries for metrics which count small things (tries, queries).
pub const COUNT_BUCKETS: &[f64] = &[1.0, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0, 16.0, 32.0, 64.0];

/// Register help text and units with the installed recorder. Call once, after
/// installing it.
pub fn describe() {
    describe_counter!(SERVER_LIMITED, "Turned away by a server limit");
    metrics::describe_gauge!(
        DNSSEC_SIGNATURE_EXPIRY,
        "When the first signature of a zone runs out, as a Unix time"
    );
    describe_counter!(DNSSEC_SIGNINGS, "Scheduled signings of zones, by result");
    describe_counter!(RESOLUTIONS, "Completed recursive resolutions, by result");
    describe_counter!(RESOLUTION_FAILURES, "Failed resolutions, by reason");
    describe_histogram!(
        RESOLUTION_SECONDS,
        Unit::Seconds,
        "Wall time of a resolution"
    );
    describe_histogram!(RESOLUTION_QUERIES, "Upstream queries sent per resolution");
    describe_histogram!(RESOLUTION_REFERRALS, "Referrals followed per resolution");
    describe_counter!(
        RESOLUTION_START,
        "Where resolutions started: cache or roots"
    );
    describe_counter!(
        UPSTREAM_REPLIES,
        "Replies from authoritative servers, by meaning"
    );
    describe_counter!(NS_ADDR, "Lookups of nameservers which had no glue");
    describe_counter!(MINIMISATION, "QNAME minimisation events");
    describe_counter!(COALESCE, "Coalescing of identical in-flight resolutions");

    describe_counter!(
        NAMESERVER_ATTEMPTS,
        "Tries at a nameserver, by transport and outcome"
    );
    describe_histogram!(
        NAMESERVER_ATTEMPT_SECONDS,
        Unit::Seconds,
        "Time of a try at a nameserver, by transport and outcome"
    );
    describe_counter!(
        EXCHANGES,
        "Exchanges with a zone's servers, retries included"
    );
    describe_histogram!(
        EXCHANGE_SECONDS,
        Unit::Seconds,
        "Time of an exchange, retries included"
    );
    describe_histogram!(EXCHANGE_TRIES, "Tries used by an exchange");
    describe_counter!(RESPONSES_INVALID, "Replies discarded as invalid, by reason");
    describe_counter!(CASE_MISMATCH, "Replies which did not preserve 0x20 case");
    describe_counter!(
        BAILIWICK_VIOLATIONS,
        "Replies with records outside the server's bailiwick"
    );
    describe_counter!(
        BAILIWICK_REMOVED,
        "Records removed for being out of bailiwick, by section"
    );
    describe_gauge!(REGISTRY_SIZE, "Nameservers currently remembered");
    describe_counter!(
        REGISTRY_EVICTIONS,
        "Nameservers dropped to stay within capacity"
    );

    describe_counter!(CACHE_LOOKUPS, "Cache lookups, by cache and result");
    describe_histogram!(
        CACHE_OPERATION_SECONDS,
        Unit::Seconds,
        "Time in a SQLite cache operation"
    );
    describe_histogram!(
        SQLITE_WAIT_SECONDS,
        Unit::Seconds,
        "Time waiting for a SQLite connection"
    );
    describe_counter!(CLEANUP_FAILURES, "Failed cache cleanups");

    describe_counter!(
        SERVER_RESPONSES,
        "Responses sent to clients, by response code"
    );
    describe_counter!(
        SERVER_UNANSWERED,
        "Requests which could not be answered at all"
    );
    describe_counter!(RECURSION_REQUESTS, "Requests seen by the recursion gate");
    describe_counter!(RECURSIVE_FALLBACK, "What the recursive fallback did");
}

/// Test support: capture what is emitted.
#[cfg(test)]
pub(crate) mod capture {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use metrics_util::{CompositeKey, MetricKind};
    use std::collections::HashMap;

    /// Everything a recorder saw, ready to query.
    #[allow(clippy::type_complexity)]
    pub struct Captured(HashMap<(MetricKind, String, Vec<(String, String)>), DebugValue>);

    /// Run `future` with a recorder installed for this task only, and return
    /// what it emitted.
    pub async fn record<F: std::future::Future>(future: F) -> (F::Output, Captured) {
        let recorder = DebuggingRecorder::new();
        let snapshotter: Snapshotter = recorder.snapshotter();
        let output = {
            let guard = metrics::set_default_local_recorder(&recorder);
            let output = future.await;
            drop(guard);
            output
        };
        let map = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _unit, _desc, value)| {
                let key: CompositeKey = key;
                let kind = key.kind();
                let name = key.key().name().to_string();
                let mut labels: Vec<_> = key
                    .key()
                    .labels()
                    .map(|l| (l.key().to_string(), l.value().to_string()))
                    .collect();
                labels.sort();
                ((kind, name, labels), value)
            })
            .collect();
        (output, Captured(map))
    }

    impl Captured {
        fn find(
            &self,
            kind: MetricKind,
            name: &str,
            labels: &[(&str, &str)],
        ) -> Option<&DebugValue> {
            let mut want: Vec<(String, String)> = labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            want.sort();
            self.0.get(&(kind, name.to_string(), want))
        }

        /// A counter's value, zero if it was never touched.
        pub fn counter(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
            match self.find(MetricKind::Counter, name, labels) {
                Some(DebugValue::Counter(n)) => *n,
                _ => 0,
            }
        }

        /// A gauge's last value.
        pub fn gauge(&self, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
            match self.find(MetricKind::Gauge, name, labels) {
                Some(DebugValue::Gauge(v)) => Some(v.into_inner()),
                _ => None,
            }
        }

        /// The values recorded in a histogram.
        pub fn histogram(&self, name: &str, labels: &[(&str, &str)]) -> Vec<f64> {
            match self.find(MetricKind::Histogram, name, labels) {
                Some(DebugValue::Histogram(values)) => {
                    values.iter().map(|v| v.into_inner()).collect()
                }
                _ => Vec::new(),
            }
        }
    }
}
