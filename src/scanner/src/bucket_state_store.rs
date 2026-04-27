//! Persists per-bucket daemon state in the `bucket_state` SQLite table.
//!
//! Currently only one key is stored: `"last_snapshot_ref"` — the multihash
//! bytes of the most recently produced local snapshot.  Persisting this value
//! allows conflict detection to survive daemon restarts without treating every
//! restart as a fresh (orphan) snapshot chain.

use std::sync::Arc;

use librevault_core::proto::ReferenceHash;
use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set};
use tracing::warn;

use crate::sqlentity::bucket_state;

const KEY_LAST_SNAPSHOT_REF: &str = "last_snapshot_ref";

pub struct BucketStateStore {
    rdb: Arc<DatabaseConnection>,
}

impl BucketStateStore {
    pub fn new(rdb: Arc<DatabaseConnection>) -> Self {
        Self { rdb }
    }

    pub async fn get_last_snapshot_ref(&self) -> Option<ReferenceHash> {
        bucket_state::Entity::find()
            .filter(bucket_state::Column::Key.eq(KEY_LAST_SNAPSHOT_REF))
            .one(&*self.rdb)
            .await
            .unwrap_or(None)
            .map(|m| ReferenceHash { multihash: m.value })
    }

    /// Persist (or clear) `last_snapshot_ref`.  Passing `None` deletes the row.
    pub async fn set_last_snapshot_ref(&self, r: Option<&ReferenceHash>) {
        let _ = bucket_state::Entity::delete_many()
            .filter(bucket_state::Column::Key.eq(KEY_LAST_SNAPSHOT_REF))
            .exec(&*self.rdb)
            .await;

        if let Some(refh) = r {
            let row = bucket_state::ActiveModel {
                key: Set(KEY_LAST_SNAPSHOT_REF.to_owned()),
                value: Set(refh.multihash.clone()),
            };
            if let Err(e) = row.insert(&*self.rdb).await {
                warn!("bucket_state_store: failed to persist last_snapshot_ref: {e}");
            }
        }
    }
}
