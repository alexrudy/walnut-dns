use crate::records;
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
use walnut_dns::database::{ConnectionManager, ZonePersistence};
use walnut_proto::rr::{DNSClass, Name, Zone, ZoneID, ZoneType, zone::ZoneStatus};

pub(crate) async fn connected<F, R>(
    manager: ConnectionManager,
    callback: F,
) -> Result<R, Response<Body>>
where
    F: FnOnce(&mut rusqlite::Connection) -> Result<R, rusqlite::Error> + Send + 'static,
    R: Send + 'static,
{
    let mut conn = manager.get_owned().await.map_err(|e| {
        tracing::error!("database error: {:?}", e);
        axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })?;

    let span = tracing::Span::current();

    spawn_blocking(move || span.in_scope(|| callback(&mut conn)))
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
        })
}

/// Get a single zone by ID
async fn get_zone(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
) -> Result<impl IntoResponse, Response<Body>> {
    let zone = connected(manager, move |conn| ZonePersistence::new(conn).get(id)).await?;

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
            // External zones have their own status, as in `ZoneMeta::new_for_zone_type`.
            if self.status.is_none() {
                let was_external = zone.zone_type == ZoneType::External;
                if zone_type == ZoneType::External {
                    zone.meta.status = ZoneStatus::External;
                } else if was_external {
                    zone.meta.status = ZoneStatus::Active;
                }
            }
            zone.zone_type = zone_type;
        }
    }
}

async fn patch_zone(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
    Json(patch): Json<PatchZone>,
) -> Result<impl IntoResponse, Response<Body>> {
    let status = connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let zones = ZonePersistence::new(&tx);
        let mut zone = zones.get(id)?;
        // Changing the class would orphan every record, which keeps the old one.
        if patch.dns_class.is_some_and(|class| class != zone.dns_class) {
            return Ok(StatusCode::CONFLICT);
        }
        patch.apply(&mut zone);
        zones.upsert(&zone)?;
        tx.commit()?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await?;
    Ok(status)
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

/// List every zone (id, name, status, ...) without its records.
async fn list_all_zones(
    State(manager): State<ConnectionManager>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(manager, move |conn| ZonePersistence::new(conn).summaries())
        .await
        .map(Json)
}

async fn list_zones(
    State(manager): State<ConnectionManager>,
    Path(name): Path<Name>,
) -> Result<impl IntoResponse, Response<Body>> {
    connected(manager, move |conn| {
        let zx = ZonePersistence::new(conn);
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
            let zx = ZonePersistence::new(conn);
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
            "/{id}/records",
            get(records::list_records).post(records::change_record),
        )
        .route(
            "/{id}",
            get(get_zone)
                .post(modify_zone)
                .patch(patch_zone)
                .delete(delete_zone),
        )
}
