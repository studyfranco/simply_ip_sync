//! Idempotent `SQLite`-only migration normalizing legacy UTC text timestamps (e.g. `+00:00`
//! offsets or space separators written by retired patched drivers) to upstream `sea-orm 2.0.4` /
//! `sqlx-sqlite 0.9.1` `time::OffsetDateTime` encoding (`RFC 3339` with `Z` suffix).
//!
//! `PostgreSQL` and `MySQL` keep their native `TIMESTAMPTZ` columns untouched.

use sea_orm::sea_query::{Alias, Expr, ExprTrait, Query};
use sea_orm::{ConnectionTrait, DbBackend, DbErr};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use super::runner::{MigrationTrait, SchemaManager};

/// All `time::OffsetDateTime` columns across `simply_ip_sync` entities.
/// Each table uses a single `id` (`Uuid`) primary key.
const TIMESTAMP_COLUMNS: [(&str, &str); 15] = [
    ("api_keys", "created_at"),
    ("api_keys", "updated_at"),
    ("api_key_sync_permissions", "created_at"),
    ("audit_logs", "timestamp"),
    ("destination_groups", "last_run_at"),
    ("destination_groups", "created_at"),
    ("destination_groups", "updated_at"),
    ("external_sources", "created_at"),
    ("external_sources", "updated_at"),
    ("sync_logs", "timestamp"),
    ("vault_endpoints", "created_at"),
    ("vault_endpoints", "updated_at"),
    ("vault_sync_tasks", "last_sync_at"),
    ("vault_sync_tasks", "created_at"),
    ("vault_sync_tasks", "updated_at"),
];

/// Migration normalizing stored `SQLite` `OffsetDateTime` strings to `RFC 3339` UTC `Z`.
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    fn name(&self) -> &'static str {
        "m20261229_000001_normalize_sqlite_rfc3339_z"
    }

    async fn up(&self, manager: &SchemaManager<'_>) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Sqlite {
            return Ok(());
        }
        let conn = manager.get_connection();
        for (table, column) in TIMESTAMP_COLUMNS {
            normalize_sqlite_column(conn, table, column).await?;
        }
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager<'_>) -> Result<(), DbErr> {
        // Intentional no-op: upstream `sea-orm 2.0.4` (`with-time`) / `sqlx-sqlite 0.9.1` encodes
        // UTC `OffsetDateTime` values in SQLite as RFC 3339 with a `Z` suffix; reverting would
        // break lexicographical comparisons (`<=`, `ORDER BY`) against newly written rows.
        Ok(())
    }
}

async fn normalize_sqlite_column(
    conn: &impl ConnectionTrait,
    table: &str,
    column: &str,
) -> Result<(), DbErr> {
    let id_col = Alias::new("id");
    let ts_col = Alias::new(column);
    let table_alias = Alias::new(table);

    let rows = conn
        .query_all(
            Query::select()
                .columns([id_col.clone(), ts_col.clone()])
                .from(table_alias.clone()),
        )
        .await?;

    for row in rows {
        let Some(raw) = row.try_get::<Option<String>>("", column)? else {
            continue;
        };
        let Some(normalized) = normalize_to_rfc3339_z(&raw)? else {
            continue;
        };
        let id_expr = row
            .try_get::<uuid::Uuid>("", "id")
            .map(sea_orm::sea_query::Expr::val)
            .or_else(|_| {
                row.try_get::<String>("", "id")
                    .map(sea_orm::sea_query::Expr::val)
            })?;
        conn.execute(
            Query::update()
                .table(table_alias.clone())
                .value(ts_col.clone(), normalized)
                .and_where(Expr::col(id_col.clone()).eq(id_expr)),
        )
        .await?;
    }
    Ok(())
}

fn normalize_to_rfc3339_z(raw: &str) -> Result<Option<String>, DbErr> {
    let trimmed = raw.trim().replace(' ', "T");
    let has_offset = trimmed.ends_with('Z')
        || trimmed.ends_with('z')
        || trimmed
            .split_once('T')
            .is_some_and(|(_, time)| time.contains('+') || time.contains('-'));
    let candidate = if has_offset {
        trimmed
    } else {
        format!("{trimmed}Z")
    };
    let dt = OffsetDateTime::parse(&candidate, &Rfc3339)
        .map_err(|err| DbErr::Type(format!("Invalid stored SQLite timestamp '{raw}': {err}")))?
        .to_offset(UtcOffset::UTC);
    let formatted = dt
        .format(&Rfc3339)
        .map_err(|err| DbErr::Type(format!("Failed to format SQLite timestamp '{raw}': {err}")))?;
    Ok((formatted != raw).then_some(formatted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{vault_endpoint, vault_sync_task};
    use crate::migration::{Migrator, MigratorTrait};
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, Database};
    use time::macros::datetime;

    #[test]
    fn normalize_to_rfc3339_z_converts_legacy_offsets_and_preserves_z() {
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00Z").unwrap(),
            None
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00.001Z").unwrap(),
            None
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00+00:00")
                .unwrap()
                .as_deref(),
            Some("2026-11-15T05:00:00Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-12-29 02:07:27")
                .unwrap()
                .as_deref(),
            Some("2026-12-29T02:07:27Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15T05:00:00.001+00:00")
                .unwrap()
                .as_deref(),
            Some("2026-11-15T05:00:00.001Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-11-15 06:00:00+01:00")
                .unwrap()
                .as_deref(),
            Some("2026-11-15T05:00:00Z")
        );
        assert!(normalize_to_rfc3339_z("not-a-timestamp").is_err());
    }

    async fn insert_legacy_task(
        db: &sea_orm::DatabaseConnection,
        id: uuid::Uuid,
        name: &str,
        vault_id: uuid::Uuid,
        last_sync_at: Option<&str>,
        created_at: &str,
        updated_at: &str,
    ) {
        db.execute(
            Query::insert()
                .into_table(Alias::new("vault_sync_tasks"))
                .columns([
                    Alias::new("id"),
                    Alias::new("name"),
                    Alias::new("source_vault_id"),
                    Alias::new("source_group_name"),
                    Alias::new("target_group_name"),
                    Alias::new("cron_schedule"),
                    Alias::new("mode"),
                    Alias::new("is_active"),
                    Alias::new("skip_bogon_filtering"),
                    Alias::new("last_sync_at"),
                    Alias::new("created_at"),
                    Alias::new("updated_at"),
                ])
                .values_panic([
                    id.into(),
                    name.into(),
                    vault_id.into(),
                    "src".into(),
                    "dst".into(),
                    "0 * * * *".into(),
                    "upsert".into(),
                    false.into(),
                    false.into(),
                    last_sync_at.map(str::to_owned).into(),
                    created_at.into(),
                    updated_at.into(),
                ]),
        )
        .await
        .unwrap();
    }

    async fn fetch_task_timestamps(
        db: &sea_orm::DatabaseConnection,
        id: uuid::Uuid,
    ) -> (Option<String>, String, String) {
        let row = db
            .query_one(
                Query::select()
                    .columns([
                        Alias::new("last_sync_at"),
                        Alias::new("created_at"),
                        Alias::new("updated_at"),
                    ])
                    .from(Alias::new("vault_sync_tasks"))
                    .and_where(Expr::col(Alias::new("id")).eq(id)),
            )
            .await
            .unwrap()
            .unwrap();
        (
            row.try_get::<Option<String>>("", "last_sync_at").unwrap(),
            row.try_get::<String>("", "created_at").unwrap(),
            row.try_get::<String>("", "updated_at").unwrap(),
        )
    }

    #[tokio::test]
    async fn sqlite_migration_normalizes_legacy_rows_idempotently_and_matches_sea_orm() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        let whole_dt = datetime!(2026-11-15 05:00:00 UTC);
        let frac_dt = datetime!(2026-11-15 05:00:00.123 UTC);

        let vault_id = uuid::Uuid::new_v4();
        vault_endpoint::ActiveModel {
            id: Set(vault_id),
            name: Set("test-vault".to_owned()),
            target_url: Set("https://vault.example.test".to_owned()),
            api_key: Set("placeholder-key".to_owned()),
            signing_secret: Set("placeholder-secret".to_owned()),
            description: Set(None),
            owner_key_id: Set(None),
            created_at: Set(whole_dt),
            updated_at: Set(frac_dt),
        }
        .insert(&db)
        .await
        .unwrap();

        // Prove how upstream sea-orm 2.0.4 (`with-time`) + sqlx-sqlite 0.9.1 encodes OffsetDateTime.
        let orm_id = uuid::Uuid::new_v4();
        vault_sync_task::ActiveModel {
            id: Set(orm_id),
            name: Set("orm-encoding-check".to_owned()),
            source_vault_id: Set(vault_id),
            source_group_name: Set("src".to_owned()),
            target_group_name: Set("dst".to_owned()),
            cron_schedule: Set("0 * * * *".to_owned()),
            mode: Set("upsert".to_owned()),
            is_active: Set(false),
            skip_bogon_filtering: Set(false),
            owner_key_id: Set(None),
            last_sync_at: Set(Some(frac_dt)),
            created_at: Set(whole_dt),
            updated_at: Set(frac_dt),
        }
        .insert(&db)
        .await
        .unwrap();

        assert_eq!(
            fetch_task_timestamps(&db, orm_id).await,
            (
                Some("2026-11-15T05:00:00.123Z".to_owned()),
                "2026-11-15T05:00:00Z".to_owned(),
                "2026-11-15T05:00:00.123Z".to_owned(),
            )
        );

        let legacy_null_id = uuid::Uuid::new_v4();
        insert_legacy_task(
            &db,
            legacy_null_id,
            "legacy-null",
            vault_id,
            None,
            "2026-11-15T05:00:00+00:00",
            "2026-11-15 06:00:00.001+01:00",
        )
        .await;

        let legacy_frac_id = uuid::Uuid::new_v4();
        insert_legacy_task(
            &db,
            legacy_frac_id,
            "legacy-frac",
            vault_id,
            Some("2026-11-15T05:00:00.123+00:00"),
            "2026-11-15T05:00:00Z",
            "2026-11-15T05:00:00.5+00:00",
        )
        .await;

        // Execute migration twice to prove idempotency.
        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await.unwrap();
        Migration.up(&manager).await.unwrap();

        assert_eq!(
            fetch_task_timestamps(&db, legacy_null_id).await,
            (
                None,
                "2026-11-15T05:00:00Z".to_owned(),
                "2026-11-15T05:00:00.001Z".to_owned(),
            )
        );
        assert_eq!(
            fetch_task_timestamps(&db, legacy_frac_id).await,
            (
                Some("2026-11-15T05:00:00.123Z".to_owned()),
                "2026-11-15T05:00:00Z".to_owned(),
                "2026-11-15T05:00:00.5Z".to_owned(),
            )
        );
    }
}
