//! RocksDB storage for [`ObjectMetadata`] messages (`"bucket.object:"` prefix).

use std::sync::Arc;

use librevault_core::proto::{ObjectMetadata, ReferenceHash};
use rocksdb::DB;

use crate::rdb::RocksDBObjectCRUD;

/// Storage for [`ObjectMetadata`] objects keyed by their reference hash.
pub struct ObjectMetadataStorage {
    db: Arc<DB>,
}

impl RocksDBObjectCRUD<ObjectMetadata> for ObjectMetadataStorage {
    fn db(&self) -> &DB {
        &self.db
    }

    fn prefix(&self) -> String {
        "bucket.object:".into()
    }
}

impl ObjectMetadataStorage {
    pub fn new(db: Arc<DB>) -> Self {
        Self { db }
    }
}
