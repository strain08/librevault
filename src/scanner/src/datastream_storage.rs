//! RocksDB storage for [`DataStream`] and [`ChunkMetadata`] messages.
//!
//! Both types share the same [`DB`] instance under different key prefixes:
//! - `"bucket.datastream:"` for [`DataStream`]
//! - `"bucket.chunk:"` for [`ChunkMetadata`]
//! - `"bucket.ct_to_chunk:"` for mapping ciphertext hash to [`ChunkMetadata`] hash

use std::sync::Arc;

use librevault_core::proto::{ChunkMetadata, DataStream, ReferenceHash};
use rocksdb::{DB, WriteBatch};

use crate::rdb::RocksDBObjectCRUD;

/// Combined storage for [`DataStream`] and [`ChunkMetadata`] objects.
pub struct DataStreamStorage {
    db: Arc<DB>,
}

impl RocksDBObjectCRUD<DataStream> for DataStreamStorage {
    fn db(&self) -> &DB {
        &*self.db
    }

    fn prefix(&self) -> String {
        "bucket.datastream:".into()
    }
}

impl RocksDBObjectCRUD<ChunkMetadata> for DataStreamStorage {
    fn db(&self) -> &DB {
        &*self.db
    }

    fn prefix(&self) -> String {
        "bucket.chunk:".into()
    }
}

impl DataStreamStorage {
    pub fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    pub fn get_chunk_md_bulk(
        &self,
        hashes: &[ReferenceHash],
    ) -> Vec<(ReferenceHash, Option<ChunkMetadata>)> {
        self.get_entity_bulk(hashes)
    }

    pub fn get_chunk_md(&self, refh: &ReferenceHash) -> Option<ChunkMetadata> {
        self.get_entity(refh)
    }

    /// Look up a [`ChunkMetadata`] hash by its ciphertext hash (`ct_hash`).
    pub fn resolve_chunk_md_by_ct_hash(&self, ct_hash: &ReferenceHash) -> Option<ReferenceHash> {
        let prefix = "bucket.ct_to_chunk:";
        let key = format!("{}{}", prefix, hex::encode(ct_hash.as_ref()));
        self.db.get(key).ok().flatten().map(|v| ReferenceHash { multihash: v })
    }

    pub fn put_datastream(&self, datastream: &DataStream) {
        self.put_entity(datastream);
    }

    pub fn put_chunk_md(&self, chunk_md: &ChunkMetadata) {
        use librevault_core::indexer::reference::ReferenceMaker;
        let (_, refh) = chunk_md.reference();
        
        let mut batch = WriteBatch::default();
        
        // 1. Put ChunkMetadata
        let prefix = "bucket.chunk:";
        let key = format!("{}{}", prefix, hex::encode(refh.as_ref()));
        batch.put(key, prost::Message::encode_to_vec(chunk_md));

        // 2. Put ct_hash index
        if let Some(ct_hash) = &chunk_md.chunk {
            let prefix = "bucket.ct_to_chunk:";
            let key = format!("{}{}", prefix, hex::encode(ct_hash.as_ref()));
            batch.put(key, refh.as_ref());
        }

        self.db.write(batch).unwrap();
    }
}
