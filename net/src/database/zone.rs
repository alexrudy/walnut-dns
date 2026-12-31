use rusqlite::named_params;
use walnut_proto::rr::Name;
use walnut_proto::rr::zone::ZoneStatus;

use crate::database::record::RecordPersistence;
use crate::{ZoneInfo as _, database::FromRow as _};
use walnut_proto::rr::{SqlName, Zone, ZoneID};

use super::QueryBuilder;

/// Persistence layer for zones
#[derive(Debug, Clone)]
pub struct ZonePersistence<'c> {
    connection: &'c rusqlite::Connection,
    active: bool,
}

impl<'c> ZonePersistence<'c> {
    /// Create a new ZonePersistence instance
    pub fn new(connection: &'c rusqlite::Connection) -> Self {
        Self {
            connection,
            active: false,
        }
    }

    pub fn active(connection: &'c rusqlite::Connection) -> Self {
        Self {
            connection,
            active: true,
        }
    }

    const TABLE: QueryBuilder<6> = QueryBuilder {
        table: "zone",
        columns: [
            "id",
            "status",
            "name",
            "zone_type",
            "allow_axfr",
            "dns_class",
        ],
        primary: "id",
    };

    /// Get a single zone by ID
    #[tracing::instrument(skip_all, fields(zone=%id), level = "trace")]
    pub fn get(&self, id: ZoneID) -> rusqlite::Result<Zone> {
        let mut stmt = if self.active {
            self.connection
                .prepare(&Self::TABLE.select("WHERE id = :zone_id AND status = :status"))?
        } else {
            self.connection
                .prepare(&Self::TABLE.select("WHERE id = :zone_id"))?
        };
        let mut zone = stmt.query_one(named_params! { ":zone_id": id }, Zone::from_row)?;

        let rx = RecordPersistence::new(self.connection);
        rx.populate_zone(&mut zone)?;

        Ok(zone)
    }

    /// List every zone in the database, without populating their records.
    #[tracing::instrument(skip_all, level = "trace")]
    pub fn summaries(&self) -> rusqlite::Result<Vec<Zone>> {
        let mut stmt = self
            .connection
            .prepare(&Self::TABLE.select("ORDER BY lower(name), id"))?;
        let zones = stmt
            .query_map(named_params! {}, Zone::from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(zones)
    }

    /// Find zones based on zone name
    #[tracing::instrument(skip_all, fields(zone=%name), level = "debug")]
    pub fn find(&self, name: &Name) -> rusqlite::Result<Option<Vec<Zone>>> {
        let mut stmt = if self.active {
            self.connection.prepare(
                &Self::TABLE.select("WHERE lower(name) = lower(:name) AND status != :status"),
            )?
        } else {
            self.connection
                .prepare(&Self::TABLE.select("WHERE lower(name) = lower(:name)"))?
        };

        let mut name = name.clone();
        loop {
            tracing::debug!(%name, "searching for zone with name={}", name);
            let mut zones = stmt
                .query_map(
                    named_params! { ":name": SqlName::from(name.clone()), ":status": ZoneStatus::Inactive },
                    Zone::from_row,
                )?
                .collect::<Result<Vec<_>, _>>()?;

            if !zones.is_empty() {
                tracing::trace!(%name, "found {} zones", zones.len());
                let rx = RecordPersistence::new(self.connection);
                rx.populate_zones(&name, zones.as_mut_slice())?;
                return Ok(Some(zones));
            }

            if !name.is_root() {
                tracing::trace!(%name, "name is not root, base_name={}", name.base_name());
                name = name.base_name();
            } else {
                tracing::trace!(%name, "name is root");
                return Ok(None);
            }
        }
    }

    #[tracing::instrument(skip_all, fields(zone=%zone.name()), level = "trace")]
    pub fn upsert(&self, zone: &Zone) -> rusqlite::Result<usize> {
        let guard = tracing::trace_span!("zone").entered();

        let mut stmt = self.connection.prepare(&Self::TABLE.upsert())?;
        tracing::trace!("preparing statement for insert with name={}", zone.name());
        let n = stmt.execute(named_params! { ":id": zone.id(), ":name": SqlName::from(zone.name().clone()), ":zone_type": zone.zone_type(), ":allow_axfr": zone.allow_axfr(), ":dns_class": u16::from(zone.dns_class()), ":status": zone.status() })?;
        if n > 0 {
            tracing::trace!("affected {} rows", n);
        } else {
            tracing::trace!("no rows affected")
        }
        drop(guard);

        if !zone.is_empty() {
            let rx = RecordPersistence::new(self.connection);
            rx.upsert_records(zone)?;
        }

        Ok(n)
    }

    /// Replace every zone called `name` with `zones`.
    ///
    /// A zone which is in both keeps its row, so rows which reference it survive. Only the
    /// zones which are not in `zones` are deleted. Zones are found again in the order given.
    #[tracing::instrument(skip_all, fields(zone=%name), level = "trace")]
    pub fn replace(&self, name: &Name, zones: &[&Zone]) -> rusqlite::Result<usize> {
        for id in self.ids(name)? {
            if !zones.iter().any(|zone| zone.id() == id) {
                self.delete(id)?;
            }
        }

        // Zones with the same name are read in rowid order. Moving a row does not delete
        // it, and references are by `id`.
        let mut reorder = self.connection.prepare(&format!(
            "UPDATE {table} SET rowid = (SELECT max(rowid) + 1 FROM {table}) WHERE id = :id",
            table = Self::TABLE.table
        ))?;

        let mut n = 0;
        for zone in zones {
            n += self.upsert(zone)?;
            // `upsert` leaves stored records alone when the zone has none.
            if zone.is_empty() {
                RecordPersistence::new(self.connection).delete_records_for_zone(zone)?;
            }
            reorder.execute(named_params! { ":id": zone.id() })?;
        }
        Ok(n)
    }

    /// The IDs of the zones called exactly `name`, in the order they are served.
    pub fn ids(&self, name: &Name) -> rusqlite::Result<Vec<ZoneID>> {
        let mut stmt = self.connection.prepare(&format!(
            "SELECT id FROM {} WHERE lower(name) = lower(:name) ORDER BY rowid",
            Self::TABLE.table
        ))?;
        stmt.query_map(
            named_params! { ":name": SqlName::from(name.clone()) },
            |row| row.get("id"),
        )?
        .collect()
    }

    /// Whether DNSSEC signing is enabled for this zone.
    pub fn is_signed_here(&self, id: ZoneID) -> rusqlite::Result<bool> {
        self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM zone_dnssec WHERE zone_id = :zone_id AND enabled)",
            named_params! { ":zone_id": id },
            |row| row.get(0),
        )
    }

    /// Delete a zone by ID
    #[tracing::instrument(skip_all, fields(zone=%id), level = "trace")]
    pub fn delete(&self, id: ZoneID) -> rusqlite::Result<usize> {
        // CASCADE will handle deleting the associated records.
        let mut stmt = self.connection.prepare(&Self::TABLE.delete())?;
        let n = stmt.execute(named_params! { ":id": id })?;
        Ok(n)
    }

    /// Clear all records for a zone by name
    #[tracing::instrument(skip_all, fields(zone=%name), level = "trace")]
    pub fn clear(&self, name: &Name) -> rusqlite::Result<usize> {
        // CASCADE will handle deleting the associated records.
        let mut stmt = self.connection.prepare(&format!(
            "DELETE FROM {} WHERE lower(name) = lower(:name)",
            Self::TABLE.table
        ))?;
        let n = stmt.execute(named_params! { ":name": SqlName::from(name.clone()) })?;
        Ok(n)
    }

    /// List all zones under a given root name
    #[tracing::instrument(skip_all, level = "trace")]
    pub fn list(&self, root: &Name) -> rusqlite::Result<Vec<Name>> {
        let mut stmt = if self.active {
            self.connection.prepare(&format!(
            "SELECT DISTINCT name FROM {table} WHERE lower(name) LIKE :name AND status != :status",
            table = Self::TABLE.table
        ))?
        } else {
            self.connection.prepare(&format!(
                "SELECT DISTINCT name FROM {table} WHERE lower(name) LIKE :name",
                table = Self::TABLE.table
            ))?
        };

        let name = format!("%{root}");
        tracing::trace!("Listing records for root: {}", name);

        let names = stmt
            .query_map(
                named_params! {":name": name, ":status": ZoneStatus::Inactive },
                |row| Ok(row.get::<_, SqlName>("name")?.into()),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    }

    /// Returns all zone names in the database
    #[tracing::instrument(skip_all, level = "trace")]
    pub fn all(&self) -> rusqlite::Result<Vec<Name>> {
        let mut stmt = self
            .connection
            .prepare(&format!("SELECT DISTINCT name FROM {}", Self::TABLE.table))?;

        let names = stmt
            .query_map(named_params! {}, |row| {
                Ok(row.get::<_, SqlName>("name")?.into())
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(names)
    }
}
