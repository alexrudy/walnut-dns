use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{Response, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde::Deserialize;
use tokio::task::spawn_blocking;
use walnut_dns::{
    ZoneInfo,
    authority::Records,
    database::{ConnectionManager, ZonePersistence},
};
use walnut_proto::rr::{
    DNSClass, Name, Record, RecordSet, RecordType, RrKey, Zone, ZoneID, ZoneType, zone::ZoneStatus,
};

async fn connected<F, R>(manager: ConnectionManager, callback: F) -> Result<R, Response<Body>>
where
    F: FnOnce(&mut rusqlite::Connection) -> Result<R, rusqlite::Error> + Send + 'static,
    R: Send + 'static,
{
    let mut conn = manager.get_owned().await.map_err(|e| {
        tracing::error!("database error: {:?}", e);
        axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })?;

    let span = tracing::Span::current();

    let result = spawn_blocking(move || span.in_scope(|| callback(&mut conn)))
        .await
        .map_err(|error| {
            tracing::error!("database panic: {:?}", error);
            axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })?
        .map_err(|error| {
            if matches!(error, rusqlite::Error::QueryReturnedNoRows) {
                axum::http::StatusCode::NOT_FOUND.into_response()
            } else {
                tracing::error!("database error: {:?}", error);
                axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        });

    result
}

/// Get a single zone by ID
async fn get_zone(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
) -> Result<impl IntoResponse, Response<Body>> {
    let zone = connected(manager, move |conn| ZonePersistence::new(&conn).get(id)).await?;

    Ok(Json(zone))
}

/// Modify a zone by ID
async fn modify_zone(
    State(catalog): State<ConnectionManager>,
    Json(zone): Json<Zone>,
) -> Result<impl IntoResponse, Response<Body>> {
    if !zone.records.is_empty() {
        tracing::debug!("Modifying a zone with records attached is not allowed");
        return Err(axum::http::StatusCode::BAD_REQUEST.into_response());
    }

    connected(catalog, move |conn| {
        let tx = conn.transaction()?;
        ZonePersistence::new(&tx).upsert(&zone)?;
        tx.commit()?;
        Ok(())
    })
    .await?;

    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug, Deserialize)]
struct PatchZone {
    allow_axfr: Option<bool>,
    dns_class: Option<DNSClass>,
    status: Option<ZoneStatus>,
    zone_type: Option<ZoneType>,
}

impl PatchZone {
    fn apply(self, zone: &mut Zone) {
        if let Some(allow_axfr) = self.allow_axfr {
            zone.allow_axfr = allow_axfr;
        }
        if let Some(dns_class) = self.dns_class {
            zone.dns_class = dns_class;
        }
        if let Some(status) = self.status {
            zone.meta.status = status;
        }
        if let Some(zone_type) = self.zone_type {
            zone.zone_type = zone_type;
        }
    }
}

async fn patch_zone(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
    Json(patch): Json<PatchZone>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zones = ZonePersistence::new(&tx);
        let mut zone = zones.get(id)?;
        patch.apply(&mut zone);
        zones.upsert(&zone)?;
        tx.commit()?;
        Ok(())
    })
    .await?;
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

async fn delete_zone(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(manager, move |conn| {
        let tx = conn.transaction()?;
        ZonePersistence::new(&tx).delete(id)?;
        tx.commit()?;
        Ok(())
    })
    .await?;
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

async fn get_rrset(
    State(manager): State<ConnectionManager>,
    Path((id, name, rrtype)): Path<(ZoneID, Name, RecordType)>,
) -> Result<impl IntoResponse, Response<Body>> {
    let rrkey = RrKey::new(name, rrtype);
    connected(manager, move |conn| {
        let zx = ZonePersistence::new(&conn);
        let zone = zx.get(id)?;
        Ok(zone.records.get(&rrkey).cloned())
    })
    .await
    .map(Json)
}

async fn replace_rrset(
    State(manager): State<ConnectionManager>,
    Path((id, name, rrtype)): Path<(ZoneID, Name, RecordType)>,
    Json(rrset): Json<RecordSet>,
) -> Result<impl IntoResponse, Response<Body>> {
    if rrset.name() != &name || rrset.record_type() != rrtype {
        tracing::trace!(
            "RRSet name/type mismatch: {:?} != {:?} / {:?} != {:?}",
            rrset.name(),
            name,
            rrset.record_type(),
            rrtype
        );
        return Err(axum::http::StatusCode::BAD_REQUEST.into_response());
    }

    connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zx = ZonePersistence::new(&tx);
        let mut zone = zx.get(id)?;
        if zone.replace(rrset).is_none() {
            tracing::trace!("Inserting new RRSet for zone {}", id);
        } else {
            tracing::trace!("Updating RRSet for zone {}", id);
        }
        zx.upsert(&zone)?;
        tx.commit()?;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn append_rrset(
    State(manager): State<ConnectionManager>,
    Path((id, name, rrtype)): Path<(ZoneID, Name, RecordType)>,
    Json(record): Json<Record>,
) -> Result<impl IntoResponse, Response<Body>> {
    if record.record_type() != rrtype {
        return Err(axum::http::StatusCode::BAD_REQUEST.into_response());
    }

    if record.name_labels != name {
        return Err(axum::http::StatusCode::BAD_REQUEST.into_response());
    }

    let rrkey = RrKey::new(name, rrtype);

    let status = connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zx = ZonePersistence::new(&tx);
        let mut zone = zx.get(id)?;
        // The database reads records in other classes as deletions.
        if record.dns_class() != zone.dns_class {
            return Ok(StatusCode::BAD_REQUEST);
        }

        let mut serial = zone.serial();
        serial.increment();
        let rdata = record.rdata().clone();
        let changed = zone
            .upsert(record, serial)
            .expect("DNS class and record/rrkey already checked");

        if !changed {
            // Either the record is already there, or the zone refused it (e.g. next to a CNAME).
            let present = zone
                .records
                .get(&rrkey)
                .is_some_and(|rrset| rrset.records(false).any(|r| r.rdata() == &rdata));
            return Ok(if present {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::CONFLICT
            });
        }

        zx.upsert(&zone)?;
        tx.commit()?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await?;
    Ok(status)
}

async fn delete_rrset(
    State(manager): State<ConnectionManager>,
    Path((id, name, rrtype)): Path<(ZoneID, Name, RecordType)>,
) -> Result<impl IntoResponse, Response<Body>> {
    let rrkey = RrKey::new(name, rrtype);

    connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zx = ZonePersistence::new(&tx);
        let mut zone = zx.get(id)?;
        if zone.remove(&rrkey).is_none() {
            tracing::trace!("No RRSet found for zone {}", id);
            return Ok(());
        } else {
            tracing::trace!("Removed RRSet for zone {}", id);
        }
        zx.upsert(&zone)?;
        tx.commit()?;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// List every zone (id, name, status, ...) without its records.
async fn list_all_zones(
    State(manager): State<ConnectionManager>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(manager, move |conn| ZonePersistence::new(&conn).summaries())
        .await
        .map(Json)
}

async fn list_zones(
    State(manager): State<ConnectionManager>,
    Path(name): Path<Name>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(manager, move |conn| {
        let zx = ZonePersistence::new(&conn);
        let zones = zx.list(&name)?;
        Ok(zones)
    })
    .await
    .map(Json)
}

async fn find_zone(
    State(manager): State<ConnectionManager>,
    Path(name): Path<Name>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(
        manager,
        move |conn| -> Result<Option<Vec<Zone>>, rusqlite::Error> {
            let zx = ZonePersistence::new(&conn);
            let zone = zx.find(&name)?;
            Ok(zone)
        },
    )
    .await
    .map(Json)
}

pub(crate) fn router() -> Router<ConnectionManager> {
    Router::new()
        .route("/", get(list_all_zones))
        .route("/list/{name}", get(list_zones))
        .route("/find/{name}", get(find_zone))
        .route(
            "/{id}",
            get(get_zone)
                .post(modify_zone)
                .patch(patch_zone)
                .delete(delete_zone),
        )
        .route(
            "/{id}/rr/{name}/{type}",
            get(get_rrset)
                .post(replace_rrset)
                .put(append_rrset)
                .delete(delete_rrset),
        )
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use axum::http::{Method, Request, header};
    use tower::ServiceExt as _;
    use walnut_proto::rr::{TimeToLive, rdata};

    use super::*;

    fn name(name: &str) -> Name {
        Name::from_utf8(name).unwrap()
    }

    fn a_record(owner: &str, last: u8) -> Record {
        Record::from_rdata(
            name(owner),
            TimeToLive::from(300),
            rdata::A(Ipv4Addr::new(192, 0, 2, last)),
        )
        .into_record_rdata()
    }

    /// A database holding one zone, with a CNAME at `alias.example.com.`
    async fn setup() -> (tempfile::TempDir, ConnectionManager, ZoneID) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        let pool = walnut_dns::database::new(path.to_str().unwrap(), Duration::from_secs(1))
            .await
            .unwrap();
        let manager = ConnectionManager::from(pool);
        // Creating a store applies the schema migrations.
        walnut_dns::database::SqliteStore::new(manager.clone())
            .await
            .unwrap();

        let origin = name("example.com.");
        let soa = rdata::SOA::new(origin.clone(), origin.clone(), 1, 3600, 600, 86400, 60);
        let soa = Record::from_rdata(origin.clone(), TimeToLive::from(300), soa);
        let mut zone = Zone::empty(origin.clone(), soa, ZoneType::Primary, false);
        let cname = Record::from_rdata(
            name("alias.example.com."),
            TimeToLive::from(300),
            rdata::CNAME(origin),
        )
        .into_record_rdata();
        zone.replace(RecordSet::from_record(name("alias.example.com."), cname));

        let id = zone.id();
        connected(manager.clone(), move |conn| {
            ZonePersistence::new(conn).upsert(&zone)
        })
        .await
        .unwrap();

        (dir, manager, id)
    }

    async fn append(manager: &ConnectionManager, id: ZoneID, record: &Record) -> StatusCode {
        let uri = format!("/{id}/rr/{}/{}", record.name(), record.record_type());
        let request = Request::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(record).unwrap()))
            .unwrap();
        router()
            .with_state(manager.clone())
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    /// The number of records of this type at this name, as reloaded from the database.
    async fn stored(
        manager: &ConnectionManager,
        id: ZoneID,
        owner: &str,
        rrtype: RecordType,
    ) -> usize {
        let key = RrKey::new(name(owner), rrtype);
        connected(manager.clone(), move |conn| {
            let zone = ZonePersistence::new(conn).get(id)?;
            Ok(zone
                .records
                .get(&key)
                .map_or(0, |set| set.records(false).count()))
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn append_rrset_persists_records() {
        let (_dir, manager, id) = setup().await;
        let owner = "www.example.com.";

        // Creates the set, appends to it, then repeats a record.
        for (last, expected) in [(1, 1), (2, 2), (2, 2)] {
            let status = append(&manager, id, &a_record(owner, last)).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            assert_eq!(stored(&manager, id, owner, RecordType::A).await, expected);
        }
    }

    #[tokio::test]
    async fn append_rrset_rejects_records_it_cannot_store() {
        let (_dir, manager, id) = setup().await;

        let alias = "alias.example.com.";
        let status = append(&manager, id, &a_record(alias, 1)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(stored(&manager, id, alias, RecordType::A).await, 0);

        let mut chaos = a_record("www.example.com.", 1);
        chaos.set_dns_class(DNSClass::CH);
        let status = append(&manager, id, &chaos).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
