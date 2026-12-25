//! The single error type returned by every fallible operation reachable from an HTTP handler.
//!
//! A variant here is a status code plus a message shape, never domain logic. Handlers convert
//! into this type via `?` (through `#[from]` impls) or by constructing a variant directly.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Every failure a handler, job, or background worker in this crate can return.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// A database operation failed. Detail is logged server-side only; the response is generic.
    #[error("database error")]
    DbError(#[from] sea_orm::DbErr),
    /// The caller supplied a malformed or invalid payload.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// The caller did not authenticate successfully.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// The caller authenticated but may not perform the requested action.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// The requested resource does not exist, or is not visible to the caller.
    #[error("not found")]
    NotFound,
    /// The request conflicts with existing state (e.g. a duplicate unique field).
    #[error("conflict: {0}")]
    Conflict(String),
    /// A conflict carrying structured detail (e.g. a pre-flight cascade inventory).
    #[error("conflict: {message}")]
    ConflictWithDetails {
        /// Human-readable summary.
        message: String,
        /// Structured detail merged into the top level of the response body.
        details: serde_json::Value,
    },
    /// A request extractor rejected the body with its own status code (e.g. `413`).
    #[error("body rejected: {1}")]
    BodyRejected(StatusCode, String),
    /// An internal failure with no detail safe to disclose to the caller.
    #[error("internal error")]
    Internal,
}

/// Whether a [`sea_orm::DbErr`] is a transient lock/contention failure (`SQLITE_BUSY`,
/// `SQLITE_LOCKED`, pool timeout/closed, MySQL lock contention, or PostgreSQL lock/serialization
/// conflict).
fn is_transient_lock_error(err: &sea_orm::DbErr) -> bool {
    use sea_orm::{
        DbErr, RuntimeErr, SqlxError, SqlxMySqlError, SqlxPostgresError, SqlxSqliteError,
    };

    if matches!(err, DbErr::ConnectionAcquire(_)) {
        return true;
    }
    let (DbErr::Conn(runtime_err) | DbErr::Exec(runtime_err) | DbErr::Query(runtime_err)) = err
    else {
        return false;
    };
    let RuntimeErr::SqlxError(sqlx_err) = runtime_err else {
        return false;
    };
    match sqlx_err.as_ref() {
        SqlxError::PoolTimedOut | SqlxError::PoolClosed => true,
        SqlxError::Database(db_err) => {
            if let Some(mysql) = db_err.try_downcast_ref::<SqlxMySqlError>() {
                return is_mysql_contention(mysql.number());
            }
            if let Some(postgres) = db_err.try_downcast_ref::<SqlxPostgresError>() {
                return matches!(postgres.code(), "55P03" | "40001" | "40P01");
            }
            db_err.try_downcast_ref::<SqlxSqliteError>().is_some()
                && db_err.code().is_some_and(|code| {
                    code.parse::<u32>().is_ok_and(|n| matches!(n & 0xFF, 5 | 6))
                })
        }
        _ => false,
    }
}

fn is_mysql_contention(number: u16) -> bool {
    matches!(number, 1205 | 1213 | 3572) // Lock wait timeout, deadlock, NOWAIT conflict.
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            AppError::DbError(err) => {
                tracing::error!("database error: {err}");
                if is_transient_lock_error(&err) {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "Database busy or query timeout, please retry" }),
                    )
                } else {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": "Internal server error" }),
                    )
                }
            }
            AppError::InvalidInput(msg) => (StatusCode::BAD_REQUEST, json!({ "error": msg })),
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, json!({ "error": msg })),
            AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, json!({ "error": msg })),
            AppError::NotFound => (
                StatusCode::NOT_FOUND,
                json!({ "error": "Resource not found" }),
            ),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, json!({ "error": msg })),
            AppError::ConflictWithDetails { message, details } => {
                let mut body = json!({ "error": message });
                if let (Some(body_map), Some(details_map)) =
                    (body.as_object_mut(), details.as_object())
                {
                    for (key, value) in details_map {
                        if key != "error" {
                            body_map.insert(key.clone(), value.clone());
                        }
                    }
                }
                (StatusCode::CONFLICT, body)
            }
            AppError::BodyRejected(status, msg) => (status, json!({ "error": msg })),
            AppError::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "Internal server error" }),
            ),
        };
        (status, Json(body)).into_response()
    }
}

impl From<crate::crypto::CryptoError> for AppError {
    fn from(err: crate::crypto::CryptoError) -> Self {
        tracing::error!("crypto error: {err}");
        AppError::Internal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_lock_and_pool_errors_map_to_503() {
        let pool_timeout = AppError::DbError(sea_orm::DbErr::Query(
            sea_orm::RuntimeErr::SqlxError(std::sync::Arc::new(sea_orm::SqlxError::PoolTimedOut)),
        ));
        assert_eq!(
            pool_timeout.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let pool_closed = AppError::DbError(sea_orm::DbErr::Query(sea_orm::RuntimeErr::SqlxError(
            std::sync::Arc::new(sea_orm::SqlxError::PoolClosed),
        )));
        assert_eq!(
            pool_closed.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let conn_acquire = AppError::DbError(sea_orm::DbErr::ConnectionAcquire(
            sea_orm::ConnAcquireErr::Timeout,
        ));
        assert_eq!(
            conn_acquire.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let generic = AppError::DbError(sea_orm::DbErr::Custom("boom".to_owned()));
        assert_eq!(
            generic.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mysql_contention_numbers_match_expected_codes() {
        for code in [1205, 1213, 3572] {
            assert!(is_mysql_contention(code));
        }
        for code in [5, 261, 1062, 1452] {
            assert!(!is_mysql_contention(code));
        }
    }

    #[tokio::test]
    async fn conflict_with_details_never_overwrites_error_field() {
        let resp = AppError::ConflictWithDetails {
            message: "original".to_owned(),
            details: json!({ "error": "spoofed", "count": 2 }),
        }
        .into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(resp.into_body(), 4096)
            .await
            .expect("body");
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(parsed["error"], "original");
        assert_eq!(parsed["count"], 2);
    }
}
