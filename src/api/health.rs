//! Unauthenticated liveness and readiness probes. The only endpoints in the service that answer
//! without a credential, so they are held to a stricter rule than the authenticated routes:
//! disclose nothing an anonymous caller could not already infer.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use sea_orm::{EntityTrait, QuerySelect};
use serde_json::json;

use crate::entities::api_key;
use crate::entities::prelude::ApiKey;
use crate::state::AppState;

/// `GET /health`, `/healthz`. Liveness only: does not touch the database, so a database outage
/// never turns into an orchestrator restart loop.
pub async fn health_check() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "simply_ip_sync" }))
}

/// `GET /ready`, `/readyz`. Readiness: proves the database answers and the Master identity is
/// pinned. Returns `503` otherwise.
pub async fn readiness_check(State(state): State<AppState>) -> impl IntoResponse {
    // Deliberately a typed, bounded single-column query rather than a raw `SELECT 1` or an
    // unbounded `COUNT(*)`: this is the one route reachable without a credential, so it holds no
    // raw-SQL surface and avoids table-scan amplification while proving the schema is live.
    // Nothing from the database (neither row data nor error details) is disclosed.
    let db_ok = ApiKey::find()
        .select_only()
        .column(api_key::Column::Id)
        .limit(1)
        .into_tuple::<uuid::Uuid>()
        .one(&state.db)
        .await
        .is_ok();
    let master_ready = state.master_pin.get().is_some();

    if db_ok && master_ready {
        (
            StatusCode::OK,
            Json(json!({ "status": "ok", "service": "simply_ip_sync" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "not_ready", "service": "simply_ip_sync" })),
        )
    }
}
