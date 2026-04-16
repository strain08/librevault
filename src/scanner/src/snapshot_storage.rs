//! RocksDB storage for [`Snapshot`] messages (`"bucket.snapshot:"` prefix).

use std::sync::Arc;

use librevault_core::proto::Snapshot;
use rocksdb::DB;

use crate::rdb::RocksDBObjectCRUD;

/// Storage for [`Snapshot`] objects keyed by their reference hash.
pub struct SnapshotStorage {
    db: Arc<DB>,
}

impl RocksDBObjectCRUD<Snapshot> for SnapshotStorage {
    fn db(&self) -> &DB {
        &self.db
    }

    fn prefix(&self) -> String {
        "bucket.snapshot:".into()
    }
}

impl SnapshotStorage {
    pub fn new(db: Arc<DB>) -> Self {
        Self { db }
    }
}
