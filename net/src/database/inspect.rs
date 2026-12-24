//! Looking into, and flushing, the recursive resolver's caches.
//!
//! These work on a cache database which a running server may be using. The
//! server reads the database for every lookup, so a flush takes effect at once.

use jiff::Timestamp;
use rusqlite::{Connection, named_params};
use walnut_proto::rr::{Name, SqlName};

use super::{FromRow as _, record::RecordPersistence};
use crate::lookup::{CacheTimestamp, EntryMeta, QueryLookup};

/// A cached answer.
#[derive(Debug)]
pub struct CachedAnswer {
    /// The question and what it was answered with.
    pub lookup: QueryLookup,
    /// When a client last asked.
    pub last_access: Timestamp,
}

/// The cached nameservers for a zone.
#[derive(Debug)]
pub struct CachedDelegation {
    /// The delegated zone.
    pub zone: Name,
    /// When this stops being used.
    pub expires: Timestamp,
    /// Each nameserver with an address, or `None` if no address is known.
    pub servers: Vec<(Name, Option<String>)>,
}

/// One page of cache entries.
#[derive(Debug)]
pub struct Page<T> {
    /// How many unexpired entries matched.
    pub total: u64,
    /// The first of them, ordered by name.
    pub entries: Vec<T>,
}

/// What to remove from the caches.
#[derive(Debug, Clone)]
pub enum FlushScope {
    /// Everything.
    All,
    /// Entries for exactly this name.
    Name(Name),
    /// Entries for this name and every name beneath it.
    Tree(Name),
}

/// How many entries a flush removed.
#[derive(Debug, Default, Clone, Copy)]
pub struct Flushed {
    /// Cached answers removed.
    pub answers: usize,
    /// Cached delegations removed.
    pub delegations: usize,
}

/// Unexpired answers whose name contains `filter`, ignoring case.
pub fn answers(
    connection: &Connection,
    filter: &str,
    limit: u32,
    now: Timestamp,
) -> rusqlite::Result<Page<CachedAnswer>> {
    const MATCHING: &str =
        "FROM query WHERE expires >= :now AND instr(lower(name), lower(:filter)) > 0";
    let now = CacheTimestamp::from(now);

    let total = connection.query_row(
        &format!("SELECT COUNT(*) {MATCHING}"),
        named_params! { ":now": now, ":filter": filter },
        |row| row.get(0),
    )?;

    let rows = connection
        .prepare(&format!(
            "SELECT * {MATCHING} ORDER BY lower(name), record_type LIMIT :limit"
        ))?
        .query_map(
            named_params! { ":now": now, ":filter": filter, ":limit": limit },
            |row| {
                let last_access: CacheTimestamp = row.get("last_access")?;
                Ok((EntryMeta::from_row(row)?, last_access.as_utc()))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let records = RecordPersistence::new(connection);
    let entries = rows
        .into_iter()
        .map(|(entry, last_access)| {
            Ok(CachedAnswer {
                lookup: records.populate_lookup(entry)?,
                last_access,
            })
        })
        .collect::<rusqlite::Result<_>>()?;

    Ok(Page { total, entries })
}

/// Unexpired delegations whose zone contains `filter`, ignoring case.
pub fn delegations(
    connection: &Connection,
    filter: &str,
    limit: u32,
    now: Timestamp,
) -> rusqlite::Result<Page<CachedDelegation>> {
    const MATCHING: &str =
        "FROM delegation WHERE expires > :now AND instr(lower(zone), lower(:filter)) > 0";
    let now = CacheTimestamp::from(now);

    let total = connection.query_row(
        &format!("SELECT COUNT(*) {MATCHING}"),
        named_params! { ":now": now, ":filter": filter },
        |row| row.get(0),
    )?;

    let zones = connection
        .prepare(&format!(
            "SELECT zone, expires {MATCHING} ORDER BY zone LIMIT :limit"
        ))?
        .query_map(
            named_params! { ":now": now, ":filter": filter, ":limit": limit },
            |row| Ok((row.get::<_, SqlName>(0)?, row.get::<_, CacheTimestamp>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut servers = connection
        .prepare("SELECT ns_name, addr FROM delegation_server WHERE zone = ?1 ORDER BY position")?;
    let entries = zones
        .into_iter()
        .map(|(zone, expires)| {
            let servers = servers
                .query_map([&zone], |row| {
                    Ok((row.get::<_, SqlName>(0)?.into(), row.get(1)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok(CachedDelegation {
                zone: zone.into(),
                expires: expires.as_utc(),
                servers,
            })
        })
        .collect::<rusqlite::Result<_>>()?;

    Ok(Page { total, entries })
}

/// Remove entries from both caches.
///
/// The root delegation is always kept: it holds the root hints, which the
/// server only stores when it starts.
pub fn flush(connection: &mut Connection, scope: &FlushScope) -> rusqlite::Result<Flushed> {
    let (name, tree) = match scope {
        FlushScope::All => (Name::root(), true),
        FlushScope::Name(name) => (name.clone(), false),
        FlushScope::Tree(name) => (name.clone(), true),
    };
    // Everything is beneath the root.
    let everything = tree && name.is_root();
    let mut name = name;
    name.set_fqdn(true);
    let exact = SqlName::from(name.clone());
    let suffix = format!(".{}", name.to_utf8());

    let matching = |column: &str| {
        format!(
            "(:everything OR lower({column}) = lower(:name) \
             OR (:tree AND substr(lower({column}), -length(:suffix)) = lower(:suffix)))"
        )
    };

    // The records and nameservers of an entry are removed by cascade.
    connection.pragma_update(None, "foreign_keys", true)?;
    let tx = connection.transaction()?;
    let params = named_params! {
        ":everything": everything, ":name": &exact, ":tree": tree, ":suffix": &suffix,
    };
    let answers = tx.execute(
        &format!("DELETE FROM query WHERE {}", matching("name")),
        params,
    )?;
    let delegations = tx.execute(
        &format!(
            "DELETE FROM delegation WHERE zone != '.' AND {}",
            matching("zone")
        ),
        params,
    )?;
    tx.commit()?;

    Ok(Flushed {
        answers,
        delegations,
    })
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use walnut_proto::{
        op::{Query, ResponseCode},
        rr::{QueryID, RData, Record, RecordType, rdata::A},
    };

    use super::*;
    use crate::database::{
        ConnectionManager, cache::SQLiteCache, delegation::SQLiteDelegationCache,
    };

    fn name(name: &str) -> Name {
        Name::from_str(name).unwrap()
    }

    async fn filled(path: &std::path::Path) -> Connection {
        let now = Timestamp::now();
        let manager = ConnectionManager::from(Connection::open(path).unwrap());
        let answers = SQLiteCache::new(manager.clone(), Default::default())
            .await
            .unwrap();
        let delegations = SQLiteDelegationCache::new(manager, Default::default())
            .await
            .unwrap();
        delegations.seed_roots(now).await.unwrap();

        for host in [
            "example.com.",
            "WWW.Example.com.",
            "badexample.com.",
            "example.net.",
        ] {
            let record = Record::from_rdata(name(host), 300.into(), RData::A(A::new(192, 0, 2, 1)));
            let lookup = QueryLookup::new(
                QueryID::new(),
                Query::query(name(host), RecordType::A),
                vec![record],
                ResponseCode::NoError,
                CacheTimestamp::from(now + jiff::SignedDuration::from_secs(300)),
            );
            answers.insert(&lookup, now).await.unwrap();
        }
        for zone in ["example.com.", "example.net."] {
            let delegation = crate::recursor::delegation::Delegation::new(
                name(zone),
                vec![crate::recursor::delegation::NsEntry::unresolved(name(
                    "ns1.example.org.",
                ))],
                now + jiff::SignedDuration::from_secs(300),
            );
            delegations.insert(&delegation, now).await.unwrap();
        }
        Connection::open(path).unwrap()
    }

    fn names(connection: &Connection, filter: &str) -> Vec<String> {
        answers(connection, filter, 100, Timestamp::now())
            .unwrap()
            .entries
            .iter()
            .map(|entry| entry.lookup.query().name().to_string().to_lowercase())
            .collect()
    }

    fn count(connection: &Connection, table: &str) -> u64 {
        connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    #[tokio::test]
    async fn lists_and_filters_entries() {
        let dir = tempfile::tempdir().unwrap();
        let connection = filled(&dir.path().join("cache.db")).await;
        let now = Timestamp::now();

        let page = answers(&connection, "", 1, now).unwrap();
        assert_eq!((page.total, page.entries.len()), (4, 1));
        assert_eq!(page.entries[0].lookup.records().answers.len(), 1);
        assert_eq!(names(&connection, "WWW"), ["www.example.com."]);

        let page = delegations(&connection, "example.com", 10, now).unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.entries[0].servers, [(name("ns1.example.org."), None)]);

        let later = now + jiff::SignedDuration::from_hours(24 * 30);
        assert_eq!(answers(&connection, "", 10, later).unwrap().total, 0);
    }

    #[tokio::test]
    async fn flushes_a_name_a_tree_or_everything() {
        let dir = tempfile::tempdir().unwrap();
        let mut connection = filled(&dir.path().join("cache.db")).await;

        let flushed = flush(&mut connection, &FlushScope::Name(name("EXAMPLE.net"))).unwrap();
        assert_eq!((flushed.answers, flushed.delegations), (1, 1));

        let flushed = flush(&mut connection, &FlushScope::Tree(name("example.com."))).unwrap();
        assert_eq!((flushed.answers, flushed.delegations), (2, 1));
        assert_eq!(names(&connection, ""), ["badexample.com."]);
        assert_eq!(count(&connection, "record"), 1);

        let flushed = flush(&mut connection, &FlushScope::All).unwrap();
        assert_eq!((flushed.answers, flushed.delegations), (1, 0));
        assert_eq!(count(&connection, "record"), 0);
        assert_eq!(count(&connection, "delegation"), 1, "the root hints stay");
        assert!(count(&connection, "delegation_server") > 0);
    }
}
