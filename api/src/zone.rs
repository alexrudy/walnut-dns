use std::collections::btree_map::Entry;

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

    let rrkey = RrKey::new(name.clone(), rrtype);

    connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zx = ZonePersistence::new(&tx);
        let mut zone = zx.get(id)?;
        let mut serial = zone.serial();
        serial.increment();

        match zone.records.entry(rrkey) {
            Entry::Vacant(vacant_entry) => {
                vacant_entry.insert(RecordSet::from_record(name, record));
            }
            Entry::Occupied(mut occupied_entry) => {
                occupied_entry
                    .get_mut()
                    .insert(record, serial)
                    .expect("record/rrkey mismatch");
            }
        };

        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
