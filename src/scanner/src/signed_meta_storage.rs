//! RocksDB storage for [`SignedMeta`] messages, indexed by `(path_id, revision)`.
//!
//! `path_id` is `SHA3-256(object.path)` and `revision` is the `mtime` field of
//! `ObjectMetadata.FileTimes` (nanoseconds since the Unix epoch, or 0 for entries
//! that carry no file times such as deleted objects).

use std::sync::Arc;

use prost::Message;
use rocksdb::DB;
use sha3::{Digest, Sha3_256};

use librevault_core::proto::{ObjectMetadata, SignedMeta};

pub struct SignedMetaStorage {
    db: Arc<DB>,
}

impl SignedMetaStorage {
    const PREFIX: &'static [u8] = b"bucket.signed_meta:";

    pub fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    fn key(path_id: &[u8], revision: i64) -> Vec<u8> {
        let mut k = Self::PREFIX.to_vec();
        k.extend_from_slice(path_id);
        k.extend_from_slice(&revision.to_be_bytes());
        k
    }

    /// Return `true` if a `SignedMeta` for this `(path_id, revision)` pair is stored.
    pub fn has(&self, path_id: &[u8], revision: i64) -> bool {
        self.db.get(Self::key(path_id, revision)).unwrap_or(None).is_some()
    }

    /// Retrieve a stored `SignedMeta` by `(path_id, revision)`, or `None` if absent.
    pub fn get(&self, path_id: &[u8], revision: i64) -> Option<SignedMeta> {
        let bytes = self.db.get(Self::key(path_id, revision)).ok()??;
        SignedMeta::decode(bytes.as_slice()).ok()
    }

    /// Persist a `SignedMeta` under `(path_id, revision)`.
    pub fn put(&self, path_id: &[u8], revision: i64, signed_meta: &SignedMeta) {
        let bytes = signed_meta.encode_to_vec();
        let _ = self.db.put(Self::key(path_id, revision), bytes);
    }
}

/// Compute `path_id = SHA3-256(meta.path)` for use in [`PathRevision`](librevault_core::proto::PathRevision).
pub fn path_id_of(meta: &ObjectMetadata) -> Vec<u8> {
    Sha3_256::digest(&meta.path).to_vec()
}

/// Extract the revision timestamp from a decoded `ObjectMetadata`.
///
/// Revision is `mtime` in nanoseconds, or 0 for entries without file times
/// (e.g. deleted objects, directories).
pub fn revision_of(meta: &ObjectMetadata) -> i64 {
    meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0)
}
