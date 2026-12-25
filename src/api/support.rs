//! Shared plumbing used by three or more handler domains. Decides nothing: nothing here inspects
//! *who* is calling or returns a refusal that depends on the caller — that boundary belongs to
//! `guards.rs`.

use std::collections::HashSet;
use std::net::IpAddr;

use rand::RngExt;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Set};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::entities::{api_key, api_key_sync_permission, audit_log};
use crate::error::AppError;
use crate::jobs::JobSummary;

/// `api_key_sync_permissions.resource_type` value for destination groups (the RBAC-managed parent
/// resource of 1-to-N external feed sources — see `entities::destination_group`'s doc comment).
/// Individual feeds carry no RBAC of their own; permissions are always granted on the owning
/// group.
pub const RESOURCE_DESTINATION_GROUP: &str = "destination_group";
/// `api_key_sync_permissions.resource_type` value for inter-vault sync tasks.
pub const RESOURCE_SYNC_TASK: &str = "sync_task";
/// `api_key_sync_permissions.resource_type` value for vault endpoints.
pub const RESOURCE_VAULT_ENDPOINT: &str = "vault_endpoint";

/// Generates a fresh, high-entropy plaintext API key (64 hex characters).
#[must_use]
pub fn generate_random_key() -> String {
    let bytes: [u8; 32] = rand::rng().random();
    hex::encode(bytes)
}

/// Hashes a plaintext API key for storage/lookup (`api_keys.key_hash`). Matches the hashing
/// `middleware.rs` performs on every inbound `X-API-Key` header.
#[must_use]
pub fn hash_key(plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

/// The first 8 characters of a plaintext key, used for display and fast prefix lookups.
#[must_use]
pub fn key_prefix(plaintext: &str) -> String {
    plaintext.chars().take(8).collect()
}

/// Looks up the permission row (if any) that `api_key_id` holds on a specific resource.
pub async fn find_permission<C: ConnectionTrait>(
    db: &C,
    api_key_id: Uuid,
    resource_type: &str,
    resource_id: Uuid,
) -> Result<Option<api_key_sync_permission::Model>, AppError> {
    Ok(api_key_sync_permission::Entity::find()
        .filter(api_key_sync_permission::Column::ApiKeyId.eq(api_key_id))
        .filter(api_key_sync_permission::Column::ResourceType.eq(resource_type))
        .filter(api_key_sync_permission::Column::ResourceId.eq(resource_id))
        .one(db)
        .await?)
}

/// Auto-grants the creator of a new resource full rights (`can_sync`, `can_manage`,
/// `can_view_logs`) on it. Called once, immediately after a resource is created.
pub async fn grant_full_permission<C: ConnectionTrait>(
    db: &C,
    api_key_id: Uuid,
    resource_type: &str,
    resource_id: Uuid,
) -> Result<(), AppError> {
    let row = api_key_sync_permission::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(api_key_id),
        resource_type: Set(resource_type.to_owned()),
        resource_id: Set(resource_id),
        can_sync: Set(true),
        can_manage: Set(true),
        can_view_logs: Set(true),
        created_at: Set(time::OffsetDateTime::now_utc()),
    };
    api_key_sync_permission::Entity::insert(row)
        .exec(db)
        .await?;
    Ok(())
}

/// Writes one `audit_logs` row. `key` and `client_ip` are taken by value (not `Option`) because
/// every mutating handler runs behind `auth_middleware`, which guarantees both are already
/// resolved — an unattributed audit write is thereby unrepresentable, not just discouraged.
pub async fn create_audit_log<C: ConnectionTrait>(
    db: &C,
    key: &api_key::Model,
    client_ip: IpAddr,
    action: &str,
    target_resource: Option<String>,
    details: Option<String>,
) -> Result<(), AppError> {
    let log = audit_log::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(Some(key.id)),
        api_key_name: Set(key.name.clone()),
        api_key_prefix: Set(key.prefix.clone()),
        client_ip: Set(client_ip.to_string()),
        action: Set(action.to_owned()),
        target_resource: Set(target_resource),
        details: Set(details),
        timestamp: Set(time::OffsetDateTime::now_utc()),
    };
    audit_log::Entity::insert(log).exec(db).await?;
    Ok(())
}

/// Returns the set of resource IDs of `resource_type` for which `api_key_id` holds a permission row.
pub async fn permitted_resource_ids<C: ConnectionTrait>(
    db: &C,
    api_key_id: Uuid,
    resource_type: &str,
) -> Result<HashSet<Uuid>, AppError> {
    Ok(api_key_sync_permission::Entity::find()
        .filter(api_key_sync_permission::Column::ApiKeyId.eq(api_key_id))
        .filter(api_key_sync_permission::Column::ResourceType.eq(resource_type))
        .all(db)
        .await?
        .into_iter()
        .map(|p| p.resource_id)
        .collect())
}

/// Returns `true` when `caller` is Master, owns the resource, or holds a permission row on it.
pub async fn resource_visible_to<C: ConnectionTrait>(
    db: &C,
    caller: &api_key::Model,
    owner_key_id: Option<Uuid>,
    resource_type: &str,
    resource_id: Uuid,
) -> Result<bool, AppError> {
    Ok(caller.is_master
        || owner_key_id == Some(caller.id)
        || find_permission(db, caller.id, resource_type, resource_id)
            .await?
            .is_some())
}

/// Maps a unique-constraint database error to `AppError::Conflict` with the caller's message.
pub fn map_unique_conflict(err: sea_orm::DbErr, message: impl FnOnce() -> String) -> AppError {
    if matches!(
        err.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    ) {
        AppError::Conflict(message())
    } else {
        AppError::DbError(err)
    }
}

/// Validates a cron expression, returning `AppError::InvalidInput` on failure.
pub fn validate_cron(cron: &str) -> Result<(), AppError> {
    crate::scheduler::validate_cron_expression(cron)
        .map_err(|e| AppError::InvalidInput(format!("invalid cron_schedule: {e}")))
}

/// Converts a zero-row delete result into `AppError::NotFound`.
pub fn ensure_deleted(rows_affected: u64) -> Result<(), AppError> {
    if rows_affected == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Formats a [`JobSummary`] into the JSON payload returned by manual trigger endpoints.
#[must_use]
pub fn job_summary_json(summary: &JobSummary) -> serde_json::Value {
    serde_json::json!({
        "status": summary.status,
        "items_processed": summary.items_processed,
        "chunks_sent": summary.chunks_sent,
        "duration_ms": summary.duration_ms,
        "error_message": summary.error_message,
    })
}
