//! Per-bucket path index — maps each known PointerPath to its last indexed mtime.
//!
//! Used by the bucket task to skip re-indexing files whose mtime hasn't changed
//! since the last snapshot (P4 — mtime-based incremental indexing).
//!
//! Storage: the `path_index` table in the per-bucket `state.db3` SQLite database.

use std::sync::Arc;

use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set};
use tracing::warn;

use crate::sqlentity::path_index;

pub struct PathIndex {
    rdb: Arc<DatabaseConnection>,
}

impl PathIndex {
    pub fn new(rdb: Arc<DatabaseConnection>) -> Self {
        Self { rdb }
    }

    /// Return the stored mtime (nanoseconds since Unix epoch) for `path`,
    /// or `None` if the path has never been indexed.
    pub async fn get_mtime(&self, path: &[u8]) -> Option<i64> {
        path_index::Entity::find()
            .filter(path_index::Column::Path.eq(path.to_vec()))
            .one(&*self.rdb)
            .await
            .unwrap_or(None)
            .map(|m| m.mtime_ns)
    }

    /// Record (or update) the mtime for `path` after a successful index run.
    pub async fn upsert(&self, path: &[u8], mtime_ns: i64) {
        // Delete any existing record first, then insert.  This is equivalent to
        // REPLACE INTO and avoids any SeaORM on-conflict quirks.
        let _ = path_index::Entity::delete_many()
            .filter(path_index::Column::Path.eq(path.to_vec()))
            .exec(&*self.rdb)
            .await;

        let row = path_index::ActiveModel {
            path: Set(path.to_vec()),
            mtime_ns: Set(mtime_ns),
        };
        if let Err(e) = row.insert(&*self.rdb).await {
            warn!("path_index upsert failed for {path:?}: {e}");
        }
    }

    /// Remove a path from the index (called when a file is deleted).
    pub async fn remove(&self, path: &[u8]) {
        let _ = path_index::Entity::delete_many()
            .filter(path_index::Column::Path.eq(path.to_vec()))
            .exec(&*self.rdb)
            .await;
    }
}
