pub use sea_orm_migration::prelude::*;

mod m20230310_214226_init_materialized;
mod m20260416_000000_add_path_index;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20230310_214226_init_materialized::Migration),
            Box::new(m20260416_000000_add_path_index::Migration),
        ]
    }
}
