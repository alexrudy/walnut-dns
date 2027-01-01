//! SQLite-backed delegation cache.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use jiff::Timestamp;
use rusqlite::{OptionalExtension, named_params};
use walnut_proto::rr::{Name, SqlName};

use crate::cache::BoxError;
use crate::database::cache::SQLiteCacheError;
use crate::database::{ConnectionManager, OpenError, Result, monarch};
use crate::lookup::CacheTimestamp;
use crate::recursor::delegation::{
    Delegation, DelegationCache, DelegationConfig, NsEntry, RootHints, ancestors,
};
use crate::telemetry;

/// Delegations persisted in SQLite.
///
/// Only class IN is stored. Names are stored lowercased.
#[derive(Debug, Clone)]
pub struct SQLiteDelegationCache {
    manager: ConnectionManager,
    config: Arc<DelegationConfig>,
}

impl SQLiteDelegationCache {
    /// Open the cache, running migrations.
    pub async fn new(
        manager: ConnectionManager,
        config: DelegationConfig,
    ) -> Result<Self, OpenError> {
        let db = monarch();
        {
            let mut connection = manager.get().await?;
            db.migrations(&mut connection).prepare()?;
        }
        Ok(Self {
            manager,
            config: Arc::new(config),
        })
    }

    /// Store the compiled-in root hints, replacing any existing root entry.
    ///
    /// Call this at startup so that the root delegation is always fresh.
    pub async fn seed_roots(&self, now: Timestamp) -> Result<(), SQLiteCacheError> {
        let roots = RootHints::compiled_in().delegation(&self.config, now);
        self.insert(&roots, now).await
    }

    /// Store a delegation, with expiries clamped to the configured bounds.
    pub async fn insert(
        &self,
        delegation: &Delegation,
        now: Timestamp,
    ) -> Result<(), SQLiteCacheError> {
        let _timer = telemetry::OpTimer::start("delegation", "insert");
        let d = delegation.normalized(&self.config, now);
        let zone = SqlName::from(d.zone.clone());
        let mut connection = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = connection.transaction()?;
            tx.execute("DELETE FROM delegation WHERE zone = ?1", [&zone])?;
            tx.execute(
                "INSERT INTO delegation (zone, expires) VALUES (?1, ?2)",
                rusqlite::params![&zone, CacheTimestamp::from(d.expires)],
            )?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO delegation_server (zone, position, ns_name, addr, addr_expires)
                     VALUES (:zone, :position, :ns_name, :addr, :addr_expires)",
                )?;
                let mut position = 0i64;
                for server in &d.servers {
                    let ns_name = SqlName::from(server.name.clone());
                    if server.addrs.is_empty() {
                        stmt.execute(named_params! {
                            ":zone": &zone, ":position": position, ":ns_name": &ns_name,
                            ":addr": None::<String>, ":addr_expires": None::<CacheTimestamp>,
                        })?;
                        position += 1;
                    }
                    for (addr, expires) in &server.addrs {
                        stmt.execute(named_params! {
                            ":zone": &zone, ":position": position, ":ns_name": &ns_name,
                            ":addr": addr.to_string(),
                            ":addr_expires": CacheTimestamp::from(*expires),
                        })?;
                        position += 1;
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// The closest unexpired delegation enclosing `name`.
    pub async fn closest(
        &self,
        name: &Name,
        now: Timestamp,
    ) -> Result<Option<Delegation>, SQLiteCacheError> {
        let _timer = telemetry::OpTimer::start("delegation", "get");
        let candidates: Vec<SqlName> = ancestors(name).into_iter().map(SqlName::from).collect();
        let now_ts = CacheTimestamp::from(now);
        let mut connection = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = connection.transaction()?;
            for zone in &candidates {
                let expires: Option<CacheTimestamp> = tx
                    .query_row(
                        "SELECT expires FROM delegation WHERE zone = ?1 AND expires > ?2",
                        rusqlite::params![zone, now_ts],
                        |row| row.get(0),
                    )
                    .optional()?;
                let Some(expires) = expires else { continue };

                let mut stmt = tx.prepare(
                    "SELECT ns_name, addr, addr_expires FROM delegation_server
                     WHERE zone = ?1 ORDER BY position",
                )?;
                let rows = stmt.query_map([zone], |row| {
                    Ok((
                        row.get::<_, SqlName>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<CacheTimestamp>>(2)?,
                    ))
                })?;

                let mut servers: Vec<NsEntry> = Vec::new();
                for row in rows {
                    let (ns_name, addr, addr_expires) = row?;
                    let ns_name: Name = ns_name.into();
                    if servers.last().is_none_or(|s| s.name != ns_name) {
                        servers.push(NsEntry::unresolved(ns_name));
                    }
                    if let (Some(addr), Some(addr_expires)) = (addr, addr_expires) {
                        let addr: IpAddr = addr.parse().map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?;
                        if !addr_expires.is_expired(now) {
                            servers
                                .last_mut()
                                .unwrap()
                                .addrs
                                .push((addr, addr_expires.as_utc()));
                        }
                    }
                }
                drop(stmt);
                tx.commit()?;
                return Ok(Some(Delegation {
                    zone: zone.clone().into(),
                    servers,
                    expires: expires.as_utc(),
                }));
            }
            tx.commit()?;
            Ok(None)
        })
    }

    /// Remove expired delegations.
    pub async fn cleanup(&self, now: Timestamp) -> Result<(), SQLiteCacheError> {
        let _timer = telemetry::OpTimer::start("delegation", "cleanup");
        let mut connection = self.manager.get().await?;
        crate::block_in_place(|| {
            let tx = connection.transaction()?;
            tx.execute(
                "DELETE FROM delegation WHERE expires <= ?1",
                [CacheTimestamp::from(now)],
            )?;
            tx.commit()?;
            Ok(())
        })
    }
}

#[async_trait]
impl DelegationCache for SQLiteDelegationCache {
    async fn closest(&self, name: &Name, now: Timestamp) -> Result<Option<Delegation>, BoxError> {
        self.closest(name, now).await.map_err(Into::into)
    }

    async fn insert(&self, delegation: &Delegation, now: Timestamp) -> Result<(), BoxError> {
        self.insert(delegation, now).await.map_err(Into::into)
    }

    async fn cleanup(&self, now: Timestamp) -> Result<(), BoxError> {
        self.cleanup(now).await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recursor::delegation::tests::{conformance, name};

    async fn cache(config: DelegationConfig) -> SQLiteDelegationCache {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        SQLiteDelegationCache::new(ConnectionManager::from(connection), config)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn sqlite_cache_conformance() {
        let config = DelegationConfig::default();
        conformance(&cache(config.clone()).await, &config).await;
    }

    #[tokio::test]
    async fn seed_roots_is_idempotent() {
        let cache = cache(DelegationConfig::default()).await;
        let now = Timestamp::now();
        cache.seed_roots(now).await.unwrap();
        cache.seed_roots(now).await.unwrap();
        let d = cache
            .closest(&name("example.com."), now)
            .await
            .unwrap()
            .unwrap();
        assert!(d.zone.is_root());
        assert_eq!(d.servers.len(), 13);
        assert_eq!(d.servers[0].name, name("a.root-servers.net."));
        assert_eq!(d.servers[0].addrs.len(), 2);
    }

    #[tokio::test]
    async fn empty_cache_has_no_delegation() {
        let cache = cache(DelegationConfig::default()).await;
        assert!(
            cache
                .closest(&name("example.com."), Timestamp::now())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn migrates_existing_v1_database() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .execute_batch(include_str!("../migrations/01.zone.sql"))
            .unwrap();
        let manager = ConnectionManager::from(connection);
        // Opening the cache must add the delegation tables without error.
        let cache = SQLiteDelegationCache::new(manager, Default::default()).await;
        assert!(cache.is_ok());
    }
}
