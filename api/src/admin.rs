//! Serves the web admin interface, embedded from `admin/build` at compile time.

use axum::{
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use rust_embed::{Embed, EmbeddedFile};

#[derive(Embed)]
#[folder = "../admin/build"]
struct Assets;

/// Fallback handler: serve an embedded file, or the app itself for client-side routes.
pub(crate) async fn serve_asset(method: Method, uri: Uri) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::NOT_FOUND.into_response();
    }

    let path = uri.path().trim_start_matches('/');

    if let Some(file) = Assets::get(path) {
        // Files under `immutable/` have content hashes in their names.
        let cache = if path.starts_with("_app/immutable/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return respond(file, cache);
    }

    // Unknown API routes and missing scripts or styles are real errors.
    if path == "api" || path.starts_with("api/") || path.starts_with("_app/") {
        return StatusCode::NOT_FOUND.into_response();
    }

    match Assets::get("index.html") {
        Some(index) => respond(index, "no-cache"),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn respond(file: EmbeddedFile, cache: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, file.metadata.mimetype().to_owned()),
            (header::CACHE_CONTROL, cache.to_owned()),
        ],
        file.data,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, http::Request};
    use tower::ServiceExt as _;

    use super::*;

    async fn request(method: Method, path: &str) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        Router::new()
            .fallback(serve_asset)
            .oneshot(request)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn serves_app_for_client_routes() {
        for path in ["/", "/zone/some-id", "/?q=example"] {
            let response = request(Method::GET, path).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "text/html");
        }
    }

    #[tokio::test]
    async fn does_not_mask_missing_resources() {
        for path in ["/api", "/api/nope", "/_app/immutable/nope.js"] {
            let response = request(Method::GET, path).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }
        let response = request(Method::POST, "/").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
