//! axum-based web API router for managing a DNS server

use std::time::Duration;

use axum::{response::IntoResponse, routing::get};
use walnut_dns::database::ConnectionManager;

#[cfg(feature = "admin")]
mod admin;
pub mod config;
mod zone;

async fn healthz() -> impl IntoResponse {
    "ok"
}

pub async fn serve(config: config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let pool = walnut_dns::database::new(&config.db.path, Duration::from_millis(2500)).await?;
    tracing::info!(path=%config.db.path, "Connected to database");

    let router = axum::Router::new().route("/healthz", get(healthz)).nest(
        "/api/zone/",
        zone::router().with_state(ConnectionManager::from(pool)),
    );

    #[cfg(feature = "admin")]
    let router = router.fallback(admin::serve_asset);

    let address = format!("{}:{}", config.server.host, config.server.port);
    tracing::info!("Listening on {}", address);
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, router).await?;
    Ok(())
}
