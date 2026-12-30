use std::str::FromStr as _;

use crate::{ZoneState, records, signing};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{Response, StatusCode},
    response::IntoResponse,
    routing::get,
};
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use tokio::task::spawn_blocking;
use walnut_dns::{
    authority::Records as _,
    database::{ConnectionManager, ZonePersistence},
};
use walnut_proto::rr::{
    DNSClass, Name, Record, SerialNumber, Zone, ZoneID, ZoneType, rdata, zone::ZoneStatus,
};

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

    let result = connected(catalog, move |conn| {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Err(rejection) = signing::check_settings(&tx, &zone)? {
            return Ok(Err(rejection));
        }
        ZonePersistence::new(&tx).upsert(&zone)?;
        tx.commit()?;
        Ok(Ok(()))
    })
    .await?;

    Ok(match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(rejection) => rejection.into_response(),
    })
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
    connected(manager, move |conn| {
        // The whole zone is written back, so nothing else may write once it's read.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let zones = ZonePersistence::new(&tx);
        let mut zone = zones.get(id)?;
        // Changing the class would orphan every record, which keeps the old one.
        if patch.dns_class.is_some_and(|class| class != zone.dns_class) {
            return Ok(StatusCode::CONFLICT.into_response());
        }
        patch.apply(&mut zone);
        if let Err(rejection) = signing::check_settings(&tx, &zone)? {
            return Ok(rejection.into_response());
        }
        zones.upsert(&zone)?;
        tx.commit()?;
        Ok(StatusCode::NO_CONTENT.into_response())
    })
    .await
}

/// A zone to create, along with what its SOA and NS records are built from.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewZone {
    name: String,
    zone_type: ZoneType,
    /// Absolute, or relative to the zone. The first is the primary nameserver.
    nameservers: Vec<String>,
    /// Who is responsible for the zone. Defaults to `hostmaster` at the zone.
    admin_email: Option<String>,
    /// TTL of the SOA and NS records.
    ttl: Option<u32>,
}

/// Parse a name, ending it with `origin` unless it's already absolute.
fn parse_name(name: &str, origin: &Name) -> Result<Name, String> {
    let name = name.trim();
    if name == "@" {
        return Ok(origin.clone());
    }
    if name.is_empty() || name.contains(|c: char| c.is_whitespace() || c == '@') {
        return Err(format!("Bad name: {name:?}"));
    }
    let parsed = Name::from_str(name).map_err(|e| format!("Bad name {name}: {e}"))?;
    if parsed.is_fqdn() {
        Ok(parsed)
    } else {
        parsed
            .append_domain(origin)
            .map_err(|e| format!("Bad name {name}: {e}"))
    }
}

/// The mailbox name for an SOA record: `jane.doe@example.com` is one label,
/// `jane.doe`, followed by the domain.
fn parse_mailbox(email: &str, origin: &Name) -> Result<Name, String> {
    let Some((local, domain)) = email.trim().split_once('@') else {
        return Err(format!("Bad email address: {email}"));
    };
    let bad = |e| format!("Bad email address {email}: {e}");
    let mut domain = parse_name(domain, &Name::root()).map_err(bad)?;
    domain.set_fqdn(true);
    if local.is_empty() || local.contains(char::is_whitespace) {
        return Err(format!("Bad email address: {email}"));
    }
    domain
        .prepend_label(local)
        .map_err(|e| format!("Bad email address for {origin}: {e}"))
}

impl NewZone {
    /// Build the zone, or explain what's wrong with the request.
    fn build(self) -> Result<Zone, String> {
        let mut name = parse_name(&self.name, &Name::root())?.to_lowercase();
        name.set_fqdn(true);
        if name.is_root() {
            return Err("A zone name is required".into());
        }

        let nameservers = self
            .nameservers
            .iter()
            .map(|server| parse_name(server, &name))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(primary) = nameservers.first() else {
            return Err("At least one nameserver is required".into());
        };
        let mailbox = match self.admin_email.as_deref().map(str::trim) {
            None | Some("") => parse_name("hostmaster", &name)?,
            Some(email) => parse_mailbox(email, &name)?,
        };

        let ttl = self.ttl.unwrap_or(3600);
        let soa = rdata::SOA::new(primary.clone(), mailbox, 1, 7200, 3600, 1_209_600, 300);
        let soa = Record::from_rdata(name.clone(), ttl.into(), soa);
        let mut zone = Zone::empty(name.clone(), soa, self.zone_type, false);
        for server in nameservers {
            let ns = Record::from_rdata(name.clone(), ttl.into(), rdata::NS(server));
            zone.upsert(ns.into_record_rdata(), SerialNumber::ZERO)
                .map_err(|e| format!("Bad nameserver: {e}"))?;
        }
        Ok(zone)
    }
}

async fn create_zone(
    State(manager): State<ConnectionManager>,
    Json(new): Json<NewZone>,
) -> Result<Response<Body>, Response<Body>> {
    let zone = match new.build() {
        Ok(zone) => zone,
        Err(message) => return Ok((StatusCode::BAD_REQUEST, message).into_response()),
    };

    let created = connected(manager, move |conn| {
        // Take the write lock before looking, so two requests can't both insert.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let zones = ZonePersistence::new(&tx);
        if zones.all()?.iter().any(|name| name == zone.name()) {
            return Ok(Err(zone));
        }
        zones.upsert(&zone)?;
        tx.commit()?;
        Ok(Ok(zone))
    })
    .await?;

    Ok(match created {
        Ok(zone) => (StatusCode::CREATED, Json(zone)).into_response(),
        Err(zone) => (
            StatusCode::CONFLICT,
            format!("The zone {} already exists", zone.name()),
        )
            .into_response(),
    })
}

async fn delete_zone(
    State(manager): State<ConnectionManager>,
    Path(id): Path<ZoneID>,
) -> Result<impl IntoResponse, Response<Body>> {
    let deleted = connected(manager, move |conn| {
        let tx = conn.transaction()?;
        let deleted = ZonePersistence::new(&tx).delete(id)?;
        tx.commit()?;
        Ok(deleted)
    })
    .await?;
    Ok(if deleted == 0 {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::NO_CONTENT
    })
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

pub(crate) fn router() -> Router<ZoneState> {
    Router::new()
        .route("/", get(list_all_zones).post(create_zone))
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

#[cfg(test)]
mod tests {
    use axum::http::Request;
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use super::*;

    async fn call(router: &Router, method: &str, path: &str, body: Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn api() -> (tempfile::TempDir, ConnectionManager, Router) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        let manager = crate::connect(path.to_str().unwrap()).await.unwrap();
        let router = router().with_state(ZoneState {
            manager: manager.clone(),
            signing: Default::default(),
        });
        (dir, manager, router)
    }

    #[tokio::test]
    async fn creates_and_deletes_zones() {
        let (_dir, manager, router) = api().await;
        let new = json!({
            "name": "Example.COM",
            "zone_type": "Primary",
            "nameservers": ["ns1", "ns2.example.net."],
            "admin_email": "jane.doe@example.com",
        });

        let (status, body) = call(&router, "POST", "/", new.clone()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let zone: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(zone["name"], "example.com.");
        assert_eq!(zone["status"], "Active");
        let id = zone["id"].as_str().unwrap().to_owned();

        let (_, body) = call(&router, "GET", &format!("/{id}/records"), Value::Null).await;
        let records: Vec<Value> = serde_json::from_str(&body).unwrap();
        let mut data: Vec<_> = records
            .iter()
            .map(|r| r["data"].as_str().unwrap())
            .collect();
        data.sort();
        assert_eq!(
            data,
            [
                "ns1.example.com.",
                "ns1.example.com. jane\\.doe.example.com. 1 7200 3600 1209600 300",
                "ns2.example.net.",
            ]
        );

        let (status, _) = call(&router, "POST", "/", new).await;
        assert_eq!(status, StatusCode::CONFLICT);

        let path = format!("/{id}");
        let (status, _) = call(&router, "DELETE", &path, Value::Null).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = call(&router, "GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = call(&router, "DELETE", &path, Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let orphans: u32 = connected(manager, |conn| {
            conn.query_row("SELECT COUNT(*) FROM record", [], |row| row.get(0))
        })
        .await
        .unwrap();
        assert_eq!(orphans, 0);
    }

    #[tokio::test]
    async fn rejects_bad_zones() {
        let (_dir, _, router) = api().await;
        for (name, nameservers, email) in [
            ("", vec!["ns1"], None),
            (".", vec!["ns1"], None),
            ("bad name", vec!["ns1"], None),
            ("example.com", vec![], None),
            ("example.com", vec![""], None),
            ("example.com", vec!["ns1"], Some("nobody")),
        ] {
            let new = json!({
                "name": name,
                "zone_type": "Primary",
                "nameservers": nameservers,
                "admin_email": email,
            });
            let (status, body) = call(&router, "POST", "/", new).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{name} {body}");
        }
        let (_, body) = call(&router, "GET", "/", Value::Null).await;
        assert_eq!(body, "[]");
    }
}
