//! `simply_ip_sync` — threat intelligence ingestion orchestrator and multi-site inter-vault
//! replication daemon.
//!
//! [`create_app`] assembles the full route table and middleware layering; [`setup_state`] builds
//! [`state::AppState`] from a database connection. Everything else is either a handler module
//! (`api/`), a background worker (`jobs/`, `scheduler`), or a security primitive
//! (`crypto`, `middleware`, `replay`, `master`).

pub mod api;
pub mod bogon;
pub mod client;
pub mod config;
pub mod crypto;
pub mod db;
pub mod entities;
pub mod error;
pub mod extract;
pub mod jobs;
pub mod master;
pub mod middleware;
pub mod migration;
pub mod parsers;
pub mod replay;
pub mod retention;
pub mod retry;
pub mod scheduler;
pub mod state;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::HeaderValue;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{delete, get, patch, post};
use sea_orm::DatabaseConnection;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;

use state::{AppState, StartupConfigError};

/// Strict Content-Security-Policy matching the bundled zero-build vanilla SPA (no inline scripts,
/// no inline styles, no external runtime assets, no framing).
const SECURITY_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; \
connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Adds defense-in-depth HTTP security response headers (`Content-Security-Policy`,
/// `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`) to every response, and
/// `Cache-Control: no-store` to `/api/*` responses, if not already set by an inner handler.
pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers
        .entry(CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(SECURITY_CONTENT_SECURITY_POLICY));
    headers
        .entry(X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    headers
        .entry(X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    if is_api {
        headers
            .entry(CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
    }
    response
}

/// Maximum accepted request body size, in bytes. Single source of truth referenced by both the
/// router's `DefaultBodyLimit` and the inbound auth middleware's signed-body buffer cap, so the
/// two layers can never drift.
#[must_use]
pub fn max_request_body_bytes() -> usize {
    config::max_body_bytes()
}

/// Builds [`state::AppState`] from a database connection, reading environment configuration and
/// starting the cron scheduler. Does not load scheduled jobs from the database yet — call
/// `state.scheduler.boot(&state)` once the caller is ready to start dispatching.
///
/// # Errors
///
/// Returns [`StartupConfigError`] if environment configuration or scheduler initialization fails.
pub fn setup_state(db: DatabaseConnection) -> Result<AppState, StartupConfigError> {
    AppState::new(db)
}

/// Assembles the full route table: public probes outside authentication, every `/api/*` route
/// behind [`middleware::auth_middleware`], and a static-file fallback for the dashboard.
pub fn create_app(state: AppState) -> Router {
    let api_routes = Router::new()
        .route("/auth/me", get(api::get_me))
        .route("/keys", get(api::list_api_keys).post(api::create_api_key))
        .route(
            "/keys/{id}",
            get(api::get_api_key)
                .patch(api::update_api_key)
                .put(api::update_api_key)
                .delete(api::delete_api_key),
        )
        .route("/keys/{id}/rotate", post(api::rotate_api_key))
        .route("/keys/{id}/rotate-secret", post(api::rotate_signing_secret))
        .route(
            "/keys/{id}/permissions",
            get(api::list_key_permissions).put(api::grant_key_permission),
        )
        .route(
            "/keys/{id}/permissions/{permission_id}",
            delete(api::revoke_key_permission),
        )
        .route(
            "/vaults",
            get(api::list_vault_endpoints).post(api::create_vault_endpoint),
        )
        .route(
            "/vaults/{id}",
            get(api::get_vault_endpoint)
                .patch(api::update_vault_endpoint)
                .delete(api::delete_vault_endpoint),
        )
        .route("/sources/test-fetch", post(api::test_fetch_external_source))
        .route(
            "/destination-groups",
            get(api::list_destination_groups).post(api::create_destination_group),
        )
        .route(
            "/destination-groups/{id}",
            get(api::get_destination_group)
                .patch(api::update_destination_group)
                .delete(api::delete_destination_group),
        )
        .route(
            "/destination-groups/{id}/trigger",
            post(api::trigger_destination_group),
        )
        .route(
            "/destination-groups/{group_id}/feeds",
            post(api::create_feed),
        )
        .route(
            "/destination-groups/{group_id}/feeds/{feed_id}",
            patch(api::update_feed).delete(api::delete_feed),
        )
        .route(
            "/sync-tasks",
            get(api::list_vault_sync_tasks).post(api::create_vault_sync_task),
        )
        .route(
            "/sync-tasks/{id}",
            get(api::get_vault_sync_task)
                .patch(api::update_vault_sync_task)
                .delete(api::delete_vault_sync_task),
        )
        .route(
            "/sync-tasks/{id}/trigger",
            post(api::trigger_vault_sync_task),
        )
        .route("/sync-logs", get(api::list_sync_logs))
        .route("/audit-logs", get(api::list_audit_logs))
        .route("/settings", get(api::get_settings))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth_middleware,
        ));

    Router::new()
        .route("/health", get(api::health_check))
        .route("/healthz", get(api::health_check))
        .route("/ready", get(api::readiness_check))
        .route("/readyz", get(api::readiness_check))
        .nest("/api", api_routes)
        .fallback_service(ServeDir::new("static"))
        .layer(DefaultBodyLimit::max(max_request_body_bytes()))
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
