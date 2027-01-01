//! Database Catalogs for DNS

use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

use camino::Utf8PathBuf;
use monarch_db::{Backup, MonarchDB, StaticMonarchConfiguration};
use parking_lot::Mutex;
use serde::Deserialize;

#[cfg(feature = "__dnssec")]
pub use self::dnssec::{DEFAULT_SIG_VALIDITY, DnsKey, KeyRole};
use self::journal::SqliteJournal;
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
pub use self::keys::{
    DnsSecKeyStore, KeyError, KeyProvider, KeyState, MasterKey, SealedKey, StoredKey, ZoneSettings,
};
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
pub use self::signer::{
    MAX_RESIGN_INTERVAL, SignError, SignReport, ZoneCheck, ZoneSigner, ZoneStatusReport,
    earliest_expiry, immediate, zone_status,
};
use crate::catalog::{CatalogError, CatalogManager, CatalogStore};
use walnut_proto::rr::{Name, Zone, ZoneID};

pub mod cache;
pub mod delegation;
#[cfg(feature = "__dnssec")]
pub mod dnssec;
pub mod inspect;
pub mod journal;
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
mod keys;
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
mod rollover;
#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
mod signer;

#[cfg(feature = "pool")]
pub type Error = bb8::RunError<rusqlite::Error>;
#[cfg(not(feature = "pool"))]
pub type Error = rusqlite::Error;

pub type Result<T, E = Error> = ::std::result::Result<T, E>;

/// Why a database could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The database could not be reached or read.
    #[error(transparent)]
    Database(#[from] Error),
    /// The database could not be backed up or migrated, or is from a newer build.
    #[error(transparent)]
    Migration(#[from] monarch_db::Error),
}

#[cfg(feature = "pool")]
mod pool;

#[cfg(feature = "pool")]
pub use pool::{RusqliteConnectionManager, new};

pub(crate) mod query;
pub(crate) mod record;
pub(crate) mod zone;
pub use self::record::RecordPersistence;
pub use self::zone::ZonePersistence;
pub use walnut_proto::serialize::sqlite::FromRow;

const MONARCH: StaticMonarchConfiguration<3> = StaticMonarchConfiguration {
    name: "walnut",
    enable_foreign_keys: true,
    migrations: [
        include_str!("../migrations/01.zone.sql"),
        include_str!("../migrations/02.delegation.sql"),
        include_str!("../migrations/03.dnssec.sql"),
    ],
};

/// The migrations for the database, which is backed up before any of them run.
///
/// An older build refuses a database with migrations it doesn't know, unless
/// every one of them begins with `-- monarch: compatible`. Mark a new migration
/// that way only if older builds can still read and write the database after it.
pub(crate) fn monarch() -> MonarchDB {
    MonarchDB::from(MONARCH).with_backup(Backup::beside_database().keep(3))
}

/// Provides access to a (possibly) pooled connection
#[derive(Debug, Clone)]
pub struct ConnectionManager {
    inner: InnerConnectionManager,
}

#[derive(Debug, Clone)]
enum InnerConnectionManager {
    #[cfg(feature = "pool")]
    Pool(self::pool::Pool),
    Single(Arc<Mutex<rusqlite::Connection>>),
}

impl From<rusqlite::Connection> for ConnectionManager {
    fn from(value: rusqlite::Connection) -> Self {
        tracing::trace!("New single connection");
        ConnectionManager {
            inner: InnerConnectionManager::Single(Arc::new(Mutex::new(value))),
        }
    }
}

#[cfg(feature = "pool")]
impl From<self::pool::Pool> for ConnectionManager {
    fn from(value: self::pool::Pool) -> Self {
        tracing::trace!("New pooled connection");

        ConnectionManager {
            inner: InnerConnectionManager::Pool(value),
        }
    }
}

impl ConnectionManager {
    /// Get the underlying conneciton
    pub async fn get(&self) -> Result<Connection<'_>> {
        // The time to get a connection is the time spent behind other users
        // of the database, which is what contention looks like.
        let started = std::time::Instant::now();
        let connection = match &self.inner {
            #[cfg(feature = "pool")]
            InnerConnectionManager::Pool(pool) => pool.get().await.map(Connection::pool),
            InnerConnectionManager::Single(locked) => Ok(Connection::single(locked.lock())),
        };
        ::metrics::histogram!(crate::telemetry::SQLITE_WAIT_SECONDS)
            .record(started.elapsed().as_secs_f64());
        connection
    }

    pub async fn get_owned(&self) -> Result<Connection<'static>> {
        match &self.inner {
            #[cfg(feature = "pool")]
            InnerConnectionManager::Pool(pool) => pool.get_owned().await.map(Connection::pool),
            InnerConnectionManager::Single(locked) => Ok(Connection::owned(locked.lock_arc())),
        }
    }
}

enum InnerConnection<'c> {
    #[cfg(feature = "pool")]
    Pool(bb8::PooledConnection<'c, self::pool::RusqliteConnectionManager>),
    Single(parking_lot::MutexGuard<'c, rusqlite::Connection>),
    Owned(parking_lot::ArcMutexGuard<parking_lot::RawMutex, rusqlite::Connection>),
}

impl<'c> std::fmt::Debug for InnerConnection<'c> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "pool")]
            InnerConnection::Pool(pool) => write!(f, "Pool({:?})", pool),
            InnerConnection::Single(locked) => write!(f, "Single({:?})", locked),
            InnerConnection::Owned(locked) => write!(f, "Owned({:?})", locked.deref()),
        }
    }
}

/// A unified connection which is either derived from a
/// single connection in a Mutex, or a proper connection pool.
#[derive(Debug)]
pub struct Connection<'c> {
    inner: InnerConnection<'c>,
}

impl<'c> Connection<'c> {
    #[cfg(feature = "pool")]
    fn pool(pool: bb8::PooledConnection<'c, self::pool::RusqliteConnectionManager>) -> Self {
        Self {
            inner: InnerConnection::Pool(pool),
        }
    }

    fn single(single: parking_lot::MutexGuard<'c, rusqlite::Connection>) -> Self {
        Self {
            inner: InnerConnection::Single(single),
        }
    }

    fn owned(
        owned: parking_lot::ArcMutexGuard<parking_lot::RawMutex, rusqlite::Connection>,
    ) -> Self {
        Self {
            inner: InnerConnection::Owned(owned),
        }
    }
}

impl<'c> Deref for Connection<'c> {
    type Target = rusqlite::Connection;

    fn deref(&self) -> &Self::Target {
        match &self.inner {
            #[cfg(feature = "pool")]
            InnerConnection::Pool(pool) => pool,
            InnerConnection::Single(single) => single,
            InnerConnection::Owned(owned) => owned.deref(),
        }
    }
}

impl<'c> DerefMut for Connection<'c> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match &mut self.inner {
            #[cfg(feature = "pool")]
            InnerConnection::Pool(pool) => pool,
            InnerConnection::Single(single) => single,
            InnerConnection::Owned(owned) => owned.deref_mut(),
        }
    }
}

/// Configuration for the SQLite database backend
///
/// This structure contains all the configuration options needed to set up
/// a SQLite database connection for the DNS server.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SqliteConfiguration {
    /// Path to the SQLite database file
    ///
    /// If None, an in-memory database will be used. For persistent storage,
    /// provide a path to where the database file should be created or opened.
    #[serde(default)]
    path: Option<Utf8PathBuf>,

    /// Busy timeout in milliseconds
    ///
    /// How long to wait when the database is locked by another connection
    /// before giving up. Only used when connection pooling is enabled.
    #[allow(dead_code)]
    busy_timeout: Option<u64>,
}

/// SQLite-based DNS zone and record storage
///
/// SqliteStore provides a complete implementation of DNS zone storage using SQLite
/// as the backend database. It supports both in-memory and file-based databases,
/// with optional connection pooling for improved concurrency.
///
/// The store handles:
/// - Zone metadata storage and retrieval
/// - DNS record persistence with proper indexing
/// - Transaction-based operations for consistency
/// - Automatic database schema migrations
/// - Connection pooling (when enabled)
#[derive(Debug, Clone)]
pub struct SqliteStore {
    manager: ConnectionManager,
}

impl SqliteStore {
    /// Create a new SQLite store with an existing connection manager
    ///
    /// Initializes the SQLite store with the provided connection manager
    /// and applies any necessary database migrations.
    ///
    /// # Arguments
    ///
    /// * `manager` - The connection manager to use for database access
    ///
    /// # Returns
    ///
    /// A new SqliteStore instance
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be accessed or migrations fail
    pub async fn new(manager: ConnectionManager) -> Result<Self, OpenError> {
        let db = monarch();
        {
            let mut connection = manager.get().await?;
            db.migrations(&mut connection).prepare()?;
        }
        Ok(Self { manager })
    }

    /// Create a new SQLite store from configuration
    ///
    /// Creates a new SQLite store using the provided configuration.
    /// The configuration determines whether to use a file-based or in-memory database,
    /// and whether to enable connection pooling.
    ///
    /// # Arguments
    ///
    /// * `config` - The SQLite configuration
    ///
    /// # Returns
    ///
    /// A new SqliteStore instance
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be created or accessed
    pub async fn new_from_config(config: &SqliteConfiguration) -> Result<Self, OpenError> {
        let manager = if let Some(path) = &config.path {
            #[cfg(not(feature = "pool"))]
            {
                rusqlite::Connection::open(path)
                    .map_err(Error::from)?
                    .into()
            }
            #[cfg(feature = "pool")]
            {
                self::pool::new(
                    path,
                    std::time::Duration::from_millis(config.busy_timeout.unwrap_or(0)),
                )
                .await
                .map_err(Error::from)?
                .into()
            }
        } else {
            rusqlite::Connection::open_in_memory()
                .map_err(Error::from)?
                .into()
        };

        Self::new(manager).await
    }

    /// Create a new SQLite store using an in-memory database
    ///
    /// Creates a new store that uses an in-memory SQLite database.
    /// This is useful for testing or temporary storage where persistence
    /// is not required.
    ///
    /// # Returns
    ///
    /// A new SqliteStore instance with in-memory storage
    ///
    /// # Errors
    ///
    /// Returns an error if the in-memory database cannot be created
    pub async fn new_in_memory() -> Result<Self, OpenError> {
        let connection = rusqlite::Connection::open_in_memory().map_err(Error::from)?;
        Self::new(connection.into()).await
    }

    /// Get a journal for recording DNS operations
    ///
    /// Returns a journal that can be used to record DNS update operations
    /// for this store. The journal uses the same connection manager as the store.
    ///
    /// # Returns
    ///
    /// A SqliteJournal instance for this store
    pub fn journal(&self) -> SqliteJournal {
        SqliteJournal::new(self.manager.clone())
    }
}

impl From<Error> for CatalogError {
    fn from(err: Error) -> Self {
        CatalogError::new(err)
    }
}

#[cfg(feature = "pool")]
impl From<rusqlite::Error> for CatalogError {
    fn from(err: rusqlite::Error) -> Self {
        CatalogError::new(err)
    }
}

impl SqliteStore {
    /// Get a database connection from the connection manager
    ///
    /// Returns a database connection that can be used for direct SQL operations.
    /// The connection is automatically managed and will be returned to the pool
    /// when dropped (if pooling is enabled).
    ///
    /// # Returns
    ///
    /// A database connection
    ///
    /// # Errors
    ///
    /// Returns an error if no connection is available
    pub async fn connection(&self) -> Result<Connection<'_>, CatalogError> {
        self.manager.get().await.map_err(Into::into)
    }

    /// Store `zone` as the only zone of its name.
    ///
    /// If a zone of that name is already stored, `zone` takes over its ID, so that anything
    /// which references the stored zone still applies. Returns the ID used.
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be stored, or if the stored zone has DNSSEC
    /// enabled: storing it unsigned would break validation, so use a `ZoneSigner`.
    #[tracing::instrument(skip_all, fields(zone=%zone.name()), level = "debug")]
    pub async fn load(&self, mut zone: Zone) -> Result<ZoneID, CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            // Take the write lock before reading, so that two loads cannot both insert.
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let zx = ZonePersistence::new(&tx);
            let name = zone.name().clone();
            if let Some(&id) = zx.ids(&name)?.first() {
                zone.meta.id = id;
            }
            if zx.is_signed_here(zone.id())? {
                return Err(CatalogError::new(format!(
                    "zone {name} has DNSSEC enabled, and must be signed as it is loaded"
                )));
            }
            zx.replace(&name, &[&zone])?;
            tx.commit()?;
            Ok(zone.id())
        })
    }
}

#[async_trait::async_trait]
impl CatalogStore<Zone> for SqliteStore {
    #[tracing::instrument(skip_all, fields(%origin), level = "debug")]
    async fn find(&self, origin: &Name) -> Result<Option<Vec<Zone>>, CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx = ZonePersistence::active(&tx);
            let zones = zx.find(origin)?;
            tx.commit()?;
            tracing::debug!(
                "found {n} zones",
                n = zones.as_ref().map(|z| z.len()).unwrap_or_default()
            );
            Ok(zones)
        })
    }

    #[tracing::instrument(skip_all, fields(zone=%name), level = "debug")]
    async fn upsert(&self, name: Name, zones: &[&Zone]) -> Result<(), CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx = ZonePersistence::active(&tx);
            let n = zx.replace(&name, zones)?;
            tx.commit()?;
            tracing::debug!("upsert {n} zones");
            Ok(())
        })
    }

    #[tracing::instrument(skip_all, level = "debug")]
    async fn list(&self, name: &Name) -> Result<Vec<Name>, CatalogError> {
        let conn = self.manager.get().await?;
        tracing::trace!("List records for {name}");
        crate::block_in_place(|| {
            let zx = ZonePersistence::active(&conn);
            let names = zx.list(name)?;
            tracing::debug!("list {n} zones", n = names.len());
            Ok(names)
        })
    }

    #[tracing::instrument(skip_all, fields(zone=%name), level = "debug")]
    async fn remove(&self, name: &Name) -> Result<Option<Vec<Zone>>, CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx = ZonePersistence::active(&tx);
            let zones = zx.find(name)?;
            let n = zx.clear(name)?;
            tracing::debug!("removed {n} zones");
            tx.commit()?;
            Ok(zones)
        })
    }
}

#[async_trait::async_trait]
impl CatalogManager<Zone> for SqliteStore {
    /// Get a zone by its unique identifier
    ///
    /// Retrieves a complete zone (including all its records) from the database
    /// using the zone's unique ID.
    ///
    /// # Arguments
    ///
    /// * `id` - The unique identifier of the zone to retrieve
    ///
    /// # Returns
    ///
    /// The zone with all its records
    ///
    /// # Errors
    ///
    /// Returns an error if the zone is not found or cannot be loaded
    #[tracing::instrument(skip_all, fields(zone=%id), level = "debug")]
    async fn get(&self, id: ZoneID) -> Result<Option<Zone>, CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx: ZonePersistence<'_> = ZonePersistence::new(&tx);
            let zone = zx.get(id)?;
            tx.commit()?;
            Ok(zone)
        })
        .map(Some)
    }

    /// Insert or update a zone and all its records
    ///
    /// Stores a zone and all its records in the database. If the zone already
    /// exists, it will be updated with the new data.
    ///
    /// # Arguments
    ///
    /// * `zone` - The zone to insert or update
    ///
    /// # Returns
    ///
    /// The number of zones affected (typically 1)
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be stored
    #[tracing::instrument(skip_all, fields(zone=%zone.name()), level = "debug")]
    async fn insert(&self, zone: &Zone) -> Result<usize, CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx = ZonePersistence::new(&tx);
            let n = zx.upsert(zone)?;
            tx.commit()?;
            tracing::debug!("insert {n} zones");
            Ok(n)
        })
    }

    /// Delete a zone and all its records
    ///
    /// Removes a zone and all associated records from the database.
    /// This operation is permanent and cannot be undone.
    ///
    /// # Arguments
    ///
    /// * `id` - The unique identifier of the zone to delete
    ///
    /// # Returns
    ///
    /// Success if the zone was deleted
    ///
    /// # Errors
    ///
    /// Returns an error if the zone cannot be deleted
    #[tracing::instrument(skip_all, fields(zone=%id), level = "debug")]
    async fn delete(&self, id: ZoneID) -> Result<(), CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx = ZonePersistence::new(&tx);
            let n = zx.delete(id)?;
            tx.commit()?;
            tracing::debug!("delete {n} zones");
            Ok(())
        })
    }

    /// Returns all zone names in the database
    #[tracing::instrument(skip_all, level = "trace")]
    async fn all(&self) -> Result<Vec<Name>, CatalogError> {
        let mut conn = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = conn.transaction()?;
            let zx = ZonePersistence::new(&tx);
            let names = zx.all()?;
            tx.commit()?;
            Ok(names)
        })
    }
}

struct QueryBuilder<const N: usize> {
    table: &'static str,
    columns: [&'static str; N],
    primary: &'static str,
}

impl<const N: usize> QueryBuilder<N> {
    fn select(&self, filters: &str) -> String {
        let columns = self.columns.join(", ");
        format!(
            "SELECT {columns} FROM {table} {filters}",
            table = self.table
        )
    }

    fn select_for_join(&self, filters: &str) -> String {
        let columns = self
            .columns
            .iter()
            .map(|c| format!("{table}.{c} AS {c}", table = self.table))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "SELECT {columns} FROM {table} {filters}",
            table = self.table
        )
    }

    fn insert(&self) -> String {
        let columns = self.columns.join(", ");
        let params = self
            .columns
            .iter()
            .map(|c| format!(":{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "INSERT INTO {table} ({columns}) VALUES ({params})",
            table = self.table
        )
    }

    fn insert_or_replace(&self) -> String {
        let columns = self.columns.join(", ");
        let params = self
            .columns
            .iter()
            .map(|c| format!(":{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "INSERT OR REPLACE INTO {table} ({columns}) VALUES ({params})",
            table = self.table
        )
    }

    fn upsert(&self) -> String {
        let conflicts = self
            .columns
            .iter()
            .filter(|&&c| c != self.primary)
            .map(|c| format!("{c}=excluded.{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{insert} ON CONFLICT ({conflict}) DO UPDATE SET {conflicts}",
            insert = self.insert(),
            conflict = self.primary
        )
    }

    fn delete(&self) -> String {
        format!(
            "DELETE FROM {table} WHERE {primary}=:{primary}",
            table = self.table,
            primary = self.primary
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ZoneInfo as _, authority::Records as _};
    use std::path::Path;
    use tempfile::TempDir;
    use walnut_proto::rr::{Record, SerialNumber, TimeToLive, Zone, ZoneType};
    use walnut_proto::rr::{RecordType, rdata};

    fn create_test_zone(name: &str) -> Zone {
        let name = Name::from_utf8(name).unwrap();
        let soa = rdata::SOA::new(
            name.clone(),
            Name::from_utf8("admin.example.com.").unwrap(),
            1,
            3600,
            1800,
            604800,
            86400,
        );
        let soa_record = Record::from_rdata(name.clone(), TimeToLive::from(3600), soa);
        Zone::empty(name, soa_record, ZoneType::Primary, false)
    }

    fn create_test_a_record() -> Record {
        let name = Name::from_utf8("www.test.example.com.").unwrap();
        let ttl = TimeToLive::from(300);
        let rdata = rdata::A::new(192, 168, 1, 1);
        Record::from_rdata(name, ttl, rdata).into_record_rdata()
    }

    #[test]
    fn test_sqlite_configuration_serde() {
        crate::subscribe();

        // Test deserialization with no path (default)
        let json = "{}";
        let config: SqliteConfiguration = serde_json::from_str(json).unwrap();
        assert!(config.path.is_none());

        // Test deserialization with path
        let json = r#"{"path": "/tmp/test.db"}"#;
        let config: SqliteConfiguration = serde_json::from_str(json).unwrap();
        assert_eq!(config.path, Some(Utf8PathBuf::from("/tmp/test.db")));
    }

    #[tokio::test]
    async fn test_sqlite_catalog_new() {
        crate::subscribe();

        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let catalog = SqliteStore::new(connection.into()).await.unwrap();

        // Should be created successfully
        assert!(catalog.manager.get().await.is_ok());
    }

    #[tokio::test]
    async fn test_sqlite_catalog_new_in_memory() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();

        // Should be created successfully with migrations applied
        assert!(catalog.manager.get().await.is_ok());
    }

    #[tokio::test]
    async fn test_sqlite_catalog_new_from_config_in_memory() {
        crate::subscribe();

        let config = SqliteConfiguration {
            path: None,
            busy_timeout: None,
        };
        let catalog = SqliteStore::new_from_config(&config).await.unwrap();

        // Should be created successfully
        assert!(catalog.manager.get().await.is_ok());
    }

    #[tokio::test]
    async fn test_sqlite_catalog_new_from_config_with_file() {
        crate::subscribe();

        let temp_dir = TempDir::new().unwrap();
        let db_path = temp_dir.path().join("test.db");
        let config = SqliteConfiguration {
            path: Some(Utf8PathBuf::from_path_buf(db_path).unwrap()),
            ..Default::default()
        };

        let catalog = SqliteStore::new_from_config(&config).await.unwrap();

        // Should be created successfully
        assert!(catalog.manager.get().await.is_ok());

        // File should exist
        assert!(Path::new(config.path.as_ref().unwrap()).exists());
    }

    #[tokio::test]
    async fn test_catalog_upsert_and_get_zone() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let zone = create_test_zone("test.example.com.");
        let zone_id = zone.id();
        let expected_name = zone.name().clone();
        let expected_type = zone.zone_type();

        // Upsert zone
        let result = catalog.insert(&zone).await;
        assert!(result.is_ok());

        // Get zone back
        let retrieved_zone = catalog.get(zone_id).await.unwrap().unwrap();
        assert_eq!(retrieved_zone.id(), zone_id);
        assert_eq!(retrieved_zone.name(), &expected_name);
        assert_eq!(retrieved_zone.zone_type(), expected_type);
    }

    #[tokio::test]
    async fn test_catalog_find_zone() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let zone = create_test_zone("test.example.com.");
        let zone_name = zone.name().clone();

        // Upsert zone
        catalog.insert(&zone).await.unwrap();

        // Find zone by name
        let found_zones = catalog.find(&zone_name).await.unwrap().unwrap();
        assert_eq!(found_zones.len(), 1);
        assert_eq!(found_zones[0].name(), &zone_name);
    }

    #[tokio::test]
    async fn test_catalog_find_nonexistent_zone() {
        crate::subscribe();
        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let nonexistent_name = Name::from_utf8("nonexistent.example.com.").unwrap();

        // Find nonexistent zone
        let found_zones = catalog.find(&nonexistent_name).await.unwrap();
        assert!(found_zones.is_none());
    }

    #[tokio::test]
    async fn test_catalog_delete_zone() {
        crate::subscribe();
        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let zone = create_test_zone("test.example.com.");
        let zone_id = zone.id();

        // Upsert zone
        catalog.insert(&zone).await.unwrap();

        // Verify zone exists
        assert!(catalog.get(zone_id).await.is_ok());

        // Delete zone
        let result = catalog.delete(zone_id).await;
        assert!(result.is_ok());

        // Verify zone no longer exists
        assert!(catalog.get(zone_id).await.is_err());
    }

    #[tokio::test]
    async fn test_catalog_list_zones() {
        crate::subscribe();
        let catalog = SqliteStore::new_in_memory().await.unwrap();

        // Start with empty list
        let root = Name::root();
        let initial_list = catalog.list(&root).await.unwrap();
        assert!(initial_list.is_empty());

        // Add a zone
        let zone = create_test_zone("test.example.com.");
        let zone_name = zone.name().clone();
        catalog.insert(&zone).await.unwrap();

        let root = Name::root();
        // List should contain the zone
        let zone_list = catalog.list(&root).await.unwrap();
        assert_eq!(zone_list.len(), 1);
        assert_eq!(zone_list[0], zone_name);
    }

    #[tokio::test]
    async fn test_catalog_multiple_zones() {
        crate::subscribe();
        let catalog = SqliteStore::new_in_memory().await.unwrap();

        // Create multiple zones
        let zone1 = create_test_zone("test.example.org.");
        let zone1_name = zone1.name().clone();
        let zone2 = {
            let name = Name::from_utf8("another.example.com.").unwrap();
            let soa = rdata::SOA::new(
                name.clone(),
                Name::from_utf8("admin.another.example.com.").unwrap(),
                1,
                3600,
                1800,
                604800,
                86400,
            );
            let soa_record = Record::from_rdata(name.clone(), TimeToLive::from(3600), soa);
            Zone::empty(name, soa_record, ZoneType::Secondary, true)
        };
        let zone2_name = zone2.name().clone();

        // Upsert both zones
        catalog.insert(&zone1).await.unwrap();
        catalog.insert(&zone2).await.unwrap();

        // List should contain both zones
        let root = Name::root();
        let zone_list = catalog.list(&root).await.unwrap();
        assert_eq!(zone_list.len(), 2);
        assert!(zone_list.contains(&zone1_name));
        assert!(zone_list.contains(&zone2_name));

        let zone_list = catalog.list(&zone1_name).await.unwrap();
        assert_eq!(zone_list.len(), 1);
        assert!(zone_list.contains(&zone1_name));
        assert!(!zone_list.contains(&zone2_name));
    }

    #[tokio::test]
    async fn test_catalog_chained_zones() {
        crate::subscribe();
        let catalog = SqliteStore::new_in_memory().await.unwrap();

        // Create multiple zones
        let zone1 = create_test_zone("test.example.com.");
        let zone2 = create_test_zone("test.example.org.");
        let name = zone1.origin().clone();
        catalog
            .upsert(name.clone(), &[&zone1, &zone2])
            .await
            .unwrap();

        // List should contain both zones
        let root = Name::root();
        let zone_list = catalog.list(&root).await.unwrap();
        assert_eq!(zone_list.len(), 2);
        assert!(zone_list.contains(&name));
    }

    #[tokio::test]
    async fn test_catalog_zone_with_records() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let mut zone = create_test_zone("test.example.com.");
        let a_record = create_test_a_record();

        // Add record to zone
        zone.upsert(a_record.clone(), SerialNumber::from(1))
            .unwrap();
        let zone_id = zone.id();

        // Upsert zone with records
        catalog.insert(&zone).await.unwrap();

        // Retrieve zone and verify records
        let retrieved_zone = catalog.get(zone_id).await.unwrap().unwrap();
        assert_eq!(retrieved_zone.records().count(), 2); // SOA + A record

        // Verify A record exists
        let a_records: Vec<_> = retrieved_zone
            .records()
            .filter(|r| r.record_type() == RecordType::A)
            .collect();
        assert_eq!(a_records.len(), 1);
    }

    #[tokio::test]
    async fn test_catalog_concurrent_access() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let zone = create_test_zone("test.example.com.");
        let zone_name = zone.name().clone();

        // Test that the catalog can handle concurrent access via Arc<Mutex<Connection>>
        let catalog_clone = catalog.clone();

        // Upsert in original
        catalog.insert(&zone).await.unwrap();

        // Read from clone
        let found_zones = catalog_clone.find(&zone_name).await.unwrap().unwrap();
        assert_eq!(found_zones.len(), 1);
    }

    #[tokio::test]
    async fn test_catalog_debug_format() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let debug_string = format!("{catalog:?}");
        assert!(debug_string.contains("Sqlite"));
    }

    #[tokio::test]
    async fn test_zone_update_serial_number() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let mut zone = create_test_zone("test.example.com.");
        let a_record = create_test_a_record();

        // Add record with serial 1
        zone.upsert(a_record.clone(), SerialNumber::from(1))
            .unwrap();
        let zone_id = zone.id();
        catalog.insert(&zone).await.unwrap();

        // Retrieve zone and add same record with serial 2 (simulating an update)
        let mut retrieved_zone = catalog.get(zone_id).await.unwrap().unwrap();
        retrieved_zone
            .upsert(a_record, SerialNumber::from(2))
            .unwrap();
        catalog.insert(&retrieved_zone).await.unwrap();

        // Retrieve and verify the zone was updated
        let final_zone = catalog.get(zone_id).await.unwrap().unwrap();
        assert_eq!(final_zone.records().count(), 2); // SOA + A record (not duplicated)
    }

    #[tokio::test]
    async fn test_zone_name_case_insensitive_search() {
        crate::subscribe();

        let catalog = SqliteStore::new_in_memory().await.unwrap();
        let zone = create_test_zone("test.example.com.");
        let expected_name = zone.name().clone();

        catalog.insert(&zone).await.unwrap();

        // Search with different case
        let upper_name = Name::from_utf8("TEST.EXAMPLE.COM.").unwrap();
        let found_zones = catalog.find(&upper_name).await.unwrap().unwrap();
        assert_eq!(found_zones.len(), 1);
        assert_eq!(found_zones[0].name(), &expected_name);
    }

    /// A zone is reconstructed from the record log by replaying entries, including the RFC 2136
    /// deletion markers (`DNSClass::NONE` / `DNSClass::ANY`) that a DNS UPDATE write-ahead log
    /// records. Loading such a log must apply the deletions rather than choke on, or resurrect,
    /// them.
    #[tokio::test]
    async fn test_record_log_replays_deletion_markers() {
        crate::subscribe();

        use crate::database::record::RecordPersistence;
        use walnut_proto::rr::{DNSClass, Name, RData, RrKey};

        let store = SqliteStore::new_in_memory().await.unwrap();

        let origin = Name::from_utf8("logtest.example.com.").unwrap();
        let www = Name::from_utf8("www.logtest.example.com.").unwrap();
        let mail = Name::from_utf8("mail.logtest.example.com.").unwrap();

        let mut zone = create_test_zone("logtest.example.com.");
        for addr in [rdata::A::new(192, 0, 2, 1), rdata::A::new(192, 0, 2, 2)] {
            zone.upsert(
                Record::from_rdata(www.clone(), TimeToLive::from(300), addr).into_record_rdata(),
                SerialNumber::ZERO,
            )
            .unwrap();
        }
        zone.upsert(
            Record::from_rdata(
                mail.clone(),
                TimeToLive::from(300),
                rdata::A::new(192, 0, 2, 3),
            )
            .into_record_rdata(),
            SerialNumber::ZERO,
        )
        .unwrap();

        // Persist a clean snapshot of the zone.
        store.insert(&zone).await.unwrap();

        // Append RFC 2136 deletion markers to the record log, as a DNS UPDATE write-ahead log would:
        //  - NONE deletes the single `www A 192.0.2.1` record (leaving 192.0.2.2 behind).
        //  - ANY (with empty rdata) deletes the entire `mail A` RRset.
        let mut none_marker = Record::from_rdata(
            www.clone(),
            TimeToLive::from(300),
            rdata::A::new(192, 0, 2, 1),
        )
        .into_record_rdata();
        none_marker.set_dns_class(DNSClass::NONE);

        let mut any_marker = Record::update0(mail.clone(), TimeToLive::from(0), RecordType::A);
        any_marker.set_dns_class(DNSClass::ANY);

        let markers = [none_marker, any_marker];
        {
            let mut conn = store.connection().await.unwrap();
            crate::block_in_place(|| {
                let tx = conn.transaction()?;
                RecordPersistence::new(&tx).insert_records_for_zone(&zone, markers.iter())?;
                tx.commit()
            })
            .unwrap();
        }

        // Reload the zone: the deletion markers must be replayed against the snapshot.
        let mut zones = store.find(&origin).await.unwrap().unwrap();
        assert_eq!(zones.len(), 1);
        let reloaded = zones.pop().unwrap();

        // The `www A` RRset should have lost only 192.0.2.1.
        let www_rrset = reloaded
            .get(&RrKey::new(www, RecordType::A))
            .expect("www A rrset should still exist");
        let www_addrs: Vec<RData> = www_rrset.records(false).map(|r| r.data().clone()).collect();
        assert_eq!(www_addrs, vec![RData::A(rdata::A::new(192, 0, 2, 2))]);

        // The `mail A` RRset should be gone entirely.
        assert!(
            reloaded
                .get(&RrKey::new(mail, RecordType::A))
                .map(|rrset| rrset.is_empty())
                .unwrap_or(true),
            "mail A rrset should have been deleted"
        );
    }
}
