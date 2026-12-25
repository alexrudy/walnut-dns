//! Browsing and flushing the recursive caches of a running `walnut-server`,
//! through the database file set as `recursion.cache` in its configuration.

use std::{path::PathBuf, str::FromStr as _, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use walnut_dns::database::inspect::{self, FlushScope};
use walnut_proto::rr::Name;

use crate::records::to_text;

/// The most entries returned at once.
const LIMIT: u32 = 200;

type Cache = Option<Arc<PathBuf>>;

/// Run `callback` against the cache database.
async fn with_cache<F, R>(cache: Cache, callback: F) -> Result<R, Response>
where
    F: FnOnce(&mut Connection) -> rusqlite::Result<R> + Send + 'static,
    R: Send + 'static,
{
    let Some(path) = cache else {
        return Err((
            StatusCode::NOT_FOUND,
            "No cache is configured. Set `cache.path` to walnut-server's `recursion.cache` file",
        )
            .into_response());
    };

    let result = tokio::task::spawn_blocking(move || {
        // Never create the file: a wrong path should be an error, not an empty cache.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(path.as_path(), flags)?;
        connection.busy_timeout(Duration::from_millis(2500))?;
        callback(&mut connection)
    })
    .await;

    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            tracing::error!("cache database error: {error}");
            Err((
                StatusCode::CONFLICT,
                format!("Unable to use the cache: {error}"),
            )
                .into_response())
        }
        Err(error) => {
            tracing::error!("cache database panic: {error}");
            Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

#[derive(Debug, Deserialize)]
struct Search {
    /// Part of a name.
    #[serde(default)]
    q: String,
}

#[derive(Debug, Serialize)]
struct Listing<T> {
    total: u64,
    entries: Vec<T>,
}

#[derive(Debug, Serialize)]
struct Answer {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    /// The response code, such as `No Error` or `Non-Existent Domain`.
    result: &'static str,
    /// Seconds until the entry expires.
    ttl: u32,
    /// Seconds since a client last asked.
    idle: u64,
    /// The records in the answer section.
    data: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Delegation {
    zone: String,
    ttl: u64,
    servers: Vec<Server>,
}

#[derive(Debug, Serialize)]
struct Server {
    name: String,
    address: Option<String>,
}

async fn list_answers(
    State(cache): State<Cache>,
    Query(search): Query<Search>,
) -> Result<impl IntoResponse, Response> {
    let now = jiff::Timestamp::now();
    let page = with_cache(cache, move |conn| {
        inspect::answers(conn, search.q.trim(), LIMIT, now)
    })
    .await?;

    let entries = page
        .entries
        .into_iter()
        .map(|entry| {
            let lookup = entry.lookup;
            Answer {
                id: lookup.id().to_string(),
                name: lookup.query().name().to_string(),
                record_type: lookup.query().query_type().to_string(),
                result: lookup.response_code().to_str(),
                ttl: lookup.ttl(now).into(),
                idle: now.duration_since(entry.last_access).as_secs().max(0) as u64,
                data: lookup
                    .records()
                    .answers
                    .iter()
                    .map(|r| format!("{} {}", r.record_type(), to_text(r.rdata())))
                    .collect(),
            }
        })
        .collect();

    Ok(Json(Listing {
        total: page.total,
        entries,
    }))
}

async fn list_delegations(
    State(cache): State<Cache>,
    Query(search): Query<Search>,
) -> Result<impl IntoResponse, Response> {
    let now = jiff::Timestamp::now();
    let page = with_cache(cache, move |conn| {
        inspect::delegations(conn, search.q.trim(), LIMIT, now)
    })
    .await?;

    let entries = page
        .entries
        .into_iter()
        .map(|entry| Delegation {
            zone: entry.zone.to_string(),
            ttl: entry.expires.duration_since(now).as_secs().max(0) as u64,
            servers: entry
                .servers
                .into_iter()
                .map(|(name, address)| Server {
                    name: name.to_string(),
                    address,
                })
                .collect(),
        })
        .collect();

    Ok(Json(Listing {
        total: page.total,
        entries,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(tag = "scope", rename_all = "lowercase")]
enum Flush {
    All,
    Name { name: String },
    Tree { name: String },
}

#[derive(Debug, Serialize)]
struct Flushed {
    answers: usize,
    delegations: usize,
}

fn parse_name(name: &str) -> Result<Name, Response> {
    let name = name.trim();
    match Name::from_str(name) {
        Ok(parsed) if !name.is_empty() => Ok(parsed),
        _ => Err((StatusCode::BAD_REQUEST, format!("Bad name: {name:?}")).into_response()),
    }
}

async fn flush(
    State(cache): State<Cache>,
    Json(request): Json<Flush>,
) -> Result<impl IntoResponse, Response> {
    let scope = match request {
        Flush::All => FlushScope::All,
        Flush::Name { name } => FlushScope::Name(parse_name(&name)?),
        Flush::Tree { name } => FlushScope::Tree(parse_name(&name)?),
    };
    tracing::info!(?scope, "flushing the cache");
    let flushed = with_cache(cache, move |conn| inspect::flush(conn, &scope)).await?;
    Ok(Json(Flushed {
        answers: flushed.answers,
        delegations: flushed.delegations,
    }))
}

pub(crate) fn router(path: Option<PathBuf>) -> Router {
    Router::new()
        .route("/answers", get(list_answers))
        .route("/delegations", get(list_delegations))
        .route("/flush", post(flush))
        .with_state(path.map(Arc::new))
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request};
    use serde_json::{Value, json};
    use tower::ServiceExt as _;
    use walnut_dns::database::{ConnectionManager, delegation::SQLiteDelegationCache};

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

    #[tokio::test]
    async fn explains_a_missing_cache() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.db");

        let (status, body) = call(&router(None), "GET", "/answers", Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("cache.path"), "{body}");

        let router = router(Some(missing.clone()));
        let (status, _) = call(&router, "GET", "/answers", Value::Null).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(!missing.exists());
    }

    #[tokio::test]
    async fn lists_and_flushes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.db");
        let manager = ConnectionManager::from(Connection::open(&path).unwrap());
        let cache = SQLiteDelegationCache::new(manager, Default::default())
            .await
            .unwrap();
        cache.seed_roots(jiff::Timestamp::now()).await.unwrap();
        let router = router(Some(path));

        let (status, body) = call(&router, "GET", "/delegations", Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let listing: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(listing["total"], 1);
        assert_eq!(listing["entries"][0]["zone"], ".");

        let (status, body) = call(&router, "POST", "/flush", json!({ "scope": "all" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, r#"{"answers":0,"delegations":0}"#);

        let bad = json!({ "scope": "tree", "name": "" });
        let (status, _) = call(&router, "POST", "/flush", bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
