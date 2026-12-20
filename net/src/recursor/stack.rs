//! Assembling a complete recursive resolver.
//!
//! [`RecursiveResolverConfiguration::build`] puts together everything this
//! crate provides for recursion, from the wire up:
//!
//! ```text
//! Coalesce → AnswerCache → RecursionLimit → CName → Recursor ─┬─ DelegationCache
//!    ▲                                                        ├─ NsAddr ─┐
//!    └────────────────────────────────────────────────────────┼──────────┘
//!                                                             └─ Retry → Case → Bailiwick
//!                                                                  → Validate → Edns → Exchange
//!                                                                  → Dispatcher → Nameserver → Channel
//! ```
//!
//! and returns a [`StackHandle`], which is a `Service<DnsQuery>`. Embedders
//! who want a different arrangement can assemble the same pieces by hand;
//! this is the usual arrangement, written once.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tower::ServiceBuilder;

use super::cname::CNameResolverLayer;
use super::coalesce::CoalesceLayer;
use super::delegation::{DelegationCache, DelegationConfig, RootHints};
use super::iterate::{Recursor, RecursorConfig};
use super::limit::RecursionLimitLayer;
use super::nsaddr::StackHandle;
use crate::authority::LookupError;
use crate::cache::{AnswerCacheLayer, DnsCache};
use crate::client::bailiwick::Bailiwick;
use crate::client::case::{CaseConfig, CaseRandomization};
use crate::client::channel::ChannelManager;
use crate::client::edns::{DEFAULT_MAX_PAYLOAD, EdnsRequest};
use crate::client::exchange::Exchange;
use crate::client::nameserver::{
    DEFAULT_CAPACITY, DispatchConfig, Dispatcher, NameserverProfile, NameserverRegistry,
};
use crate::client::retry::{Retry, RetryConfig};
use crate::client::validate::ResponseValidation;

/// Everything configurable about a recursive resolver.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RecursiveResolverConfiguration {
    /// The iteration loop: referral and query limits.
    pub recursor: RecursorConfig,
    /// TTL bounds for cached delegations, and how long the root hints last.
    pub delegation: DelegationConfig,
    /// Attempts and deadline for each hop. Authoritative servers are often
    /// dead, so the default is three tries within six seconds.
    pub retry: RetryConfig,
    /// What to do when a server does not preserve a randomized query name.
    pub case: CaseConfig,
    /// Which servers are raced, and how.
    pub dispatch: DispatchConfig,
    /// UDP payload size to advertise to authoritative servers.
    pub max_payload_len: u16,
    /// Deepest nesting of sub-queries (CNAME targets, nameserver addresses).
    pub max_depth: usize,
    /// Longest CNAME chain to follow.
    pub max_cname: usize,
    /// How many authoritative servers to remember (round trip times and
    /// health). The least recently used are forgotten beyond this.
    pub registry_capacity: usize,
}

impl Default for RecursiveResolverConfiguration {
    fn default() -> Self {
        Self {
            recursor: RecursorConfig::default(),
            delegation: DelegationConfig::default(),
            retry: RetryConfig::new(3, Duration::from_secs(6)),
            case: CaseConfig::default(),
            dispatch: DispatchConfig::default(),
            max_payload_len: DEFAULT_MAX_PAYLOAD,
            max_depth: 8,
            max_cname: 8,
            registry_capacity: DEFAULT_CAPACITY,
        }
    }
}

impl RecursiveResolverConfiguration {
    /// Build the resolver. `channels` makes the connections to authoritative
    /// servers; `answers` caches final answers and `delegations` zone cuts.
    ///
    /// Root hints are compiled in. To seed a persistent delegation cache with
    /// them, call `seed_roots` on it first.
    pub fn build<A, D>(
        &self,
        channels: ChannelManager,
        answers: Arc<A>,
        delegations: Arc<D>,
    ) -> StackHandle
    where
        A: DnsCache + Send + Sync + 'static,
        D: DelegationCache + 'static,
    {
        let registry = NameserverRegistry::with_profile(channels, NameserverProfile::plain())
            .with_capacity(self.registry_capacity);
        let exchange = Retry::new(
            CaseRandomization::new(
                Bailiwick::new(ResponseValidation::new(EdnsRequest::new(
                    Exchange::new(Dispatcher::new(registry, self.dispatch.clone())),
                    self.max_payload_len,
                ))),
                self.case,
            ),
            self.retry,
        );

        let handle = StackHandle::new();
        let roots = RootHints::compiled_in().delegation(&self.delegation, jiff::Timestamp::now());
        let recursor = Recursor::new(
            exchange,
            handle.ns_addr(),
            delegations,
            roots,
            self.recursor.clone(),
        );

        // The recursor charges the shared query budget for every upstream
        // query itself, so no separate query-count layer is needed.
        let stack = ServiceBuilder::new()
            .layer(CoalesceLayer::new())
            .layer(AnswerCacheLayer::new(answers))
            .map_err(LookupError::from)
            .layer(RecursionLimitLayer::new(self.max_depth))
            .layer(CNameResolverLayer::new(self.max_cname))
            .service(recursor);
        handle
            .set(stack)
            .unwrap_or_else(|_| unreachable!("the handle is new"));
        handle
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::ConnectionManager;
    use crate::database::cache::SQLiteCache;
    use crate::database::delegation::SQLiteDelegationCache;
    use crate::lookup::QueryLookup;
    use crate::messages::DnsQuery;
    use tower::ServiceExt as _;
    use walnut_proto::op::Query;
    use walnut_proto::rr::rdata::A;
    use walnut_proto::rr::{RData, RecordType};

    #[tokio::test]
    async fn built_stack_answers_from_its_cache_without_the_network() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let manager = ConnectionManager::from(connection);
        let answers = Arc::new(
            SQLiteCache::new(manager.clone(), Default::default())
                .await
                .unwrap(),
        );
        let delegations = Arc::new(
            SQLiteDelegationCache::new(manager, Default::default())
                .await
                .unwrap(),
        );
        delegations
            .seed_roots(jiff::Timestamp::now())
            .await
            .unwrap();

        let query = Query::query("cached.example.".parse().unwrap(), RecordType::A);
        let lookup = QueryLookup::from_rdata(query.clone(), RData::A(A::new(192, 0, 2, 1)));
        answers
            .insert(&lookup, jiff::Timestamp::now())
            .await
            .unwrap();

        let resolver = RecursiveResolverConfiguration::default().build(
            ChannelManager::new(Default::default()),
            answers,
            delegations,
        );
        let found = resolver.oneshot(DnsQuery::from(query)).await.unwrap();
        assert_eq!(found.answer_records().count(), 1);
    }

    #[test]
    fn configuration_reads_from_text() {
        let config: RecursiveResolverConfiguration = serde_json::from_str(
            r#"{"retry":{"attempts":2,"timeout":"4s"},"max_depth":5,"recursor":{"max_referrals":10}}"#,
        )
        .unwrap();
        assert_eq!(config.retry.attempts, 2);
        assert_eq!(config.retry.timeout, Duration::from_secs(4));
        assert_eq!(config.max_depth, 5);
        assert_eq!(config.recursor.max_referrals, 10);
        // Unmentioned settings keep their defaults.
        assert_eq!(config.max_cname, 8);
        assert_eq!(
            config.recursor.max_queries,
            RecursorConfig::default().max_queries
        );
    }
}
