//! axum-based web API router for managing a DNS server

use std::time::Duration;

use axum::{response::IntoResponse, routing::get};
use walnut_dns::database::{ConnectionManager, SqliteStore};

#[cfg(feature = "admin")]
mod admin;
mod cache;
pub mod config;
mod records;
mod zone;

async fn healthz() -> impl IntoResponse {
    "ok"
}

/// Open the database, creating it and applying any pending migrations.
async fn connect(path: &str) -> Result<ConnectionManager, Box<dyn std::error::Error>> {
    let pool = walnut_dns::database::new(path, Duration::from_millis(2500)).await?;
    let manager = ConnectionManager::from(pool);
    // Creating a store applies the migrations.
    SqliteStore::new(manager.clone()).await?;
    Ok(manager)
}

pub async fn serve(config: config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let manager = connect(&config.db.path).await?;
    tracing::info!(path=%config.db.path, "Connected to database");

    let router = axum::Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/zone/", zone::router().with_state(manager))
        .nest(
            "/api/cache",
            cache::router(config.cache.path.map(Into::into)),
        );

    #[cfg(feature = "admin")]
    let router = router.fallback(admin::serve_asset);

    let address = format!("{}:{}", config.server.host, config.server.port);
    tracing::info!("Listening on {}", address);
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, router).await?;
    Ok(())
}
