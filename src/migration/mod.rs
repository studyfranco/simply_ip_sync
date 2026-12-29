//! Schema migrations in application order. `SeaQuery` builds the schema and data statements.

mod runner;

pub use runner::{Migration, MigrationStatus, MigrationTrait, MigratorTrait, SchemaManager};

mod m20260101_013240_initial_schema;
mod m20260101_013241_derive_master_marker;
mod m20260818_010217_audit_attribution_not_null;
mod m20260928_033617_destination_groups;
mod m20260928_034145_vault_sync_task_bogon_filtering;
mod m20261109_000001_add_performance_indexes;
mod m20261110_000001_add_scheduling_and_lookup_indexes;
mod m20261119_112000_unify_text_columns;
mod m20261229_000001_normalize_sqlite_rfc3339_z;

/// The ordered set of migrations applied at startup.
pub struct Migrator;

impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20260101_013240_initial_schema::Migration),
            Box::new(m20260101_013241_derive_master_marker::Migration),
            Box::new(m20260818_010217_audit_attribution_not_null::Migration),
            Box::new(m20260928_033617_destination_groups::Migration),
            Box::new(m20260928_034145_vault_sync_task_bogon_filtering::Migration),
            Box::new(m20261109_000001_add_performance_indexes::Migration),
            Box::new(m20261110_000001_add_scheduling_and_lookup_indexes::Migration),
            Box::new(m20261119_112000_unify_text_columns::Migration),
            Box::new(m20261229_000001_normalize_sqlite_rfc3339_z::Migration),
        ]
    }
}
