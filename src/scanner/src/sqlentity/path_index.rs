use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, DeriveEntityModel, Eq)]
#[sea_orm(table_name = "path_index")]
pub struct Model {
    /// PointerPath bytes (bucket-relative, UTF-8, forward-slash separated).
    #[sea_orm(primary_key, auto_increment = false)]
    pub path: Vec<u8>,
    /// Last known mtime expressed as nanoseconds since Unix epoch.
    pub mtime_ns: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
