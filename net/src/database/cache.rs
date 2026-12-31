//! SQLite-backed query caching

use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use walnut_proto::op::Query;

use monarch_db::MonarchDB;

use thiserror::Error;

use crate::database::{ConnectionManager, query::QueryPersistence};
use crate::database::{MONARCH, Result};
use walnut_proto::rr::TimeToLive;

use crate::cache::{BoxError, CacheConfig, DnsCache};
use crate::lookup::QueryLookup;
use crate::telemetry;

/// Errors that can occur during cache operations.
#[derive(Debug, Error)]
pub enum SQLiteCacheError {
    /// Timeout occurred while waiting for a database connection.
    #[error("Timed Out waiting for SQLite connection")]
    TimedOut,
    /// Database operation failed.
    #[error("SQLite: {0}")]
    Database(#[from] rusqlite::Error),
}

#[cfg(feature = "pool")]
impl From<bb8::RunError<rusqlite::Error>> for SQLiteCacheError {
    fn from(error: bb8::RunError<rusqlite::Error>) -> Self {
        match error {
            bb8::RunError::User(sql_error) => sql_error.into(),
            bb8::RunError::TimedOut => SQLiteCacheError::TimedOut,
        }
    }
}

/// A DNS query cache that stores successful lookups and NXDOMAIN responses.
///
/// The cache uses SQLite as its backing store and provides configurable TTL bounds
/// for different record types. It automatically handles database migrations and
/// connection management.
///
/// # Examples
///
/// ```rust,ignore
/// let manager = ConnectionManager::from(connection);
/// let config = CacheConfig::default();
/// let cache = DnsCache::new(manager, config).await?;
///
/// // Cache a successful lookup
/// cache.insert(&cached_query, Timestamp::now()).await?;
///
/// // Retrieve from cache
/// if let Some(result) = cache.get(query, Timestamp::now()).await? {
///     // Use cached result
/// }
/// ```
#[derive(Debug, Clone)]
pub struct SQLiteCache {
    manager: ConnectionManager,
    config: Arc<CacheConfig>,
}

impl SQLiteCache {
    /// Creates a new DNS cache with the given connection manager and configuration.
    ///
    /// This method initializes the database schema by running any necessary migrations
    /// through the provided connection manager.
    ///
    /// # Arguments
    ///
    /// * `manager` - Database connection manager for SQLite operations
    /// * `config` - Cache configuration specifying TTL bounds
    ///
    /// # Returns
    ///
    /// A new `DnsCache` instance ready for use.
    ///
    /// # Errors
    ///
    /// Returns an error if database migrations fail or if the connection cannot be established.
    pub async fn new(manager: ConnectionManager, config: CacheConfig) -> Result<Self> {
        let db = MonarchDB::from(MONARCH);
        {
            let mut connection = manager.get().await?;
            db.migrations(&mut connection).prepare()?;
        };

        Ok(Self {
            manager,
            config: Arc::new(config),
        })
    }

    /// Inserts a lookup into the cache.
    ///
    /// The TTL is clamped to the configured bounds for the record type based on
    /// whether this is a positive or negative response.
    ///
    /// # Arguments
    ///
    /// * `lookup` - The lookup result to store
    /// * `now` - Current timestamp for TTL calculations
    ///
    /// # Errors
    ///
    /// Returns a `CacheError` if the database operation fails.
    pub async fn insert(
        &self,
        lookup: &QueryLookup,
        now: Timestamp,
    ) -> Result<(), SQLiteCacheError> {
        let _timer = telemetry::OpTimer::start("answer", "insert");
        let ttl = if lookup.is_success() {
            lookup.ttl(now)
        } else {
            lookup.negative_ttl().unwrap_or(TimeToLive::MIN)
        };

        let rng = if lookup.is_success() {
            self.config.positive_ttl(lookup.query_type())
        } else {
            self.config.negative_ttl(lookup.query_type())
        };

        let clamped_ttl = ttl.clamp(*rng.start(), *rng.end());

        let mut connection = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = connection.transaction()?;
            let qx = QueryPersistence::new(&tx);
            qx.insert_lookup(lookup, now.into(), clamped_ttl)?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Retrieves a cached query result if available and not expired.
    ///
    /// Searches the cache for a matching query and returns the result if found
    /// and still valid at the given timestamp.
    ///
    /// # Arguments
    ///
    /// * `query` - The DNS query to look up
    /// * `now` - Current timestamp to check expiration
    ///
    /// # Returns
    ///
    /// * `Ok(Some(lookup))` - If a valid cached result is found
    /// * `Ok(None)` - If no matching or valid cached result exists
    /// * `Err(cache_error)` - If a database error occurs
    ///
    /// # Errors
    ///
    /// Returns a `CacheError` if the database operation fails.
    pub async fn get(
        &self,
        query: Query,
        now: Timestamp,
    ) -> Result<Option<QueryLookup>, SQLiteCacheError> {
        let _timer = telemetry::OpTimer::start("answer", "get");
        let mut connection = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = connection.transaction()?;
            let qx = QueryPersistence::new(&tx);
            let entry = match qx.find(query, now.into()) {
                Ok(entry) => Ok(Some(entry)),
                Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                Err(err) => Err(err),
            }?;
            tx.commit()?;
            Ok(entry)
        })
    }

    /// Removes expired entries from the cache.
    ///
    /// This method should be called periodically to prevent the cache from
    /// growing indefinitely with expired entries.
    ///
    /// # Arguments
    ///
    /// * `now` - Current timestamp to determine which entries have expired
    ///
    /// # Errors
    ///
    /// Returns a `CacheError` if the database operation fails.
    pub async fn cleanup(&self, now: Timestamp) -> Result<(), SQLiteCacheError> {
        let _timer = telemetry::OpTimer::start("answer", "cleanup");
        let mut connection = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = connection.transaction()?;
            let qx = QueryPersistence::new(&tx);
            qx.remove_expired(now.into())?;
            tx.commit()?;
            Ok(())
        })
    }
}

#[async_trait]
impl DnsCache for SQLiteCache {
    async fn insert(&self, lookup: &QueryLookup, now: Timestamp) -> Result<(), BoxError> {
        self.insert(lookup, now).await.map_err(Into::into)
    }

    async fn get(&self, query: Query, now: Timestamp) -> Result<Option<QueryLookup>, BoxError> {
        self.get(query, now).await.map_err(Into::into)
    }

    async fn cleanup(&self, now: Timestamp) -> Result<(), BoxError> {
        self.cleanup(now).await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::CacheTimestamp;
    use jiff::SignedDuration;
    use std::str::FromStr;
    use walnut_proto::rr::QueryID;
    use walnut_proto::rr::rdata::SOA;
    use walnut_proto::rr::{Name, RData, Record, RecordType, rdata::A};

    async fn create_test_cache() -> SQLiteCache {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let manager = ConnectionManager::from(connection);
        let config = CacheConfig::default();
        SQLiteCache::new(manager, config).await.unwrap()
    }

    #[tokio::test]
    async fn test_cache_insert_and_get_lookup() {
        let cache = create_test_cache().await;
        let now = Timestamp::now();

        let query = Query::query(Name::from_str("example.com.").unwrap(), RecordType::A);
        let record = Record::from_rdata(
            Name::from_str("example.com.").unwrap(),
            300.into(),
            RData::A(A::new(192, 168, 1, 1)),
        );
        let mut lookup = QueryLookup::new(
            QueryID::new(),
            query.clone(),
            vec![record],
            walnut_proto::op::ResponseCode::NoError,
            CacheTimestamp::from(now + SignedDuration::from_secs(300)),
        );

        lookup.records.authorities.push(Record::from_rdata(
            Name::from_str("example.com.").unwrap(),
            300.into(),
            RData::SOA(SOA::new(
                Name::from_str("example.com.").unwrap(),
                Name::from_str("admin.example.com.").unwrap(),
                0,
                3600,
                3600,
                86400,
                300,
            )),
        ));

        cache.insert(&lookup, now).await.unwrap();

        let result = cache.get(query, now).await.unwrap();
        assert!(result.is_some());
        let retrieved = result.unwrap();
        assert_eq!(retrieved.query_type(), RecordType::A);
        assert_eq!(retrieved.records.authorities.len(), 1);
        assert_eq!(retrieved.records.answers.len(), 1);
    }

    #[tokio::test]
    async fn test_cache_insert_and_get_nxdomain() {
        let cache = create_test_cache().await;
        let now = Timestamp::now();

        let query = Query::query(Name::from_str("nonexistent.com.").unwrap(), RecordType::A);
        let nxdomain = QueryLookup::new(
            QueryID::new(),
            query.clone(),
            vec![],
            walnut_proto::op::ResponseCode::NXDomain,
            CacheTimestamp::from(now + SignedDuration::from_secs(300)),
        );

        cache.insert(&nxdomain, now).await.unwrap();

        let result = cache.get(query, now).await.unwrap();
        assert!(result.is_some());
        let retrieved = result.unwrap();
        assert!(retrieved.is_nxdomain());
    }

    #[tokio::test]
    async fn test_cache_cleanup() {
        let cache = create_test_cache().await;
        let now = Timestamp::now();
        let past = now - SignedDuration::from_secs(3600);

        let query = Query::query(Name::from_str("expired.com.").unwrap(), RecordType::A);
        let lookup = QueryLookup::new(
            QueryID::new(),
            query.clone(),
            vec![],
            walnut_proto::op::ResponseCode::NoError,
            CacheTimestamp::from(past),
        );

        cache.insert(&lookup, past).await.unwrap();

        let result_before = cache.get(query.clone(), now).await.unwrap();
        assert!(result_before.is_none());

        cache.cleanup(now).await.unwrap();

        let result_after = cache.get(query, now).await.unwrap();
        assert!(result_after.is_none());
    }

    #[test]
    fn test_cache_error_display() {
        let timeout_error = SQLiteCacheError::TimedOut;
        assert_eq!(
            timeout_error.to_string(),
            "Timed Out waiting for SQLite connection"
        );

        let db_error = SQLiteCacheError::Database(rusqlite::Error::InvalidColumnIndex(5));
        assert!(db_error.to_string().contains("SQLite:"));
    }
}
