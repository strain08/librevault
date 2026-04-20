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

    /// Iterate all stored `(path_id, revision)` pairs.
    ///
    /// Used after a peer handshake to re-announce our full state so a peer that
    /// connected after our initial `HaveMeta` broadcasts can catch up.
    pub fn get_all_revisions(&self) -> Vec<librevault_core::proto::PathRevision> {
        use librevault_core::proto::PathRevision;
        let prefix = Self::PREFIX;
        // key layout: PREFIX (19 B) + path_id (32 B SHA3-256) + revision (8 B big-endian i64)
        let path_id_len = 32usize;
        let revision_len = 8usize;
        let suffix_len = path_id_len + revision_len;

        self.db
            .prefix_iterator(prefix)
            .filter_map(|item| {
                let (key, _) = item.ok()?;
                let key = key.as_ref();
                if !key.starts_with(prefix) { return None; }
                let data = &key[prefix.len()..];
                if data.len() != suffix_len { return None; }
                let path_id = data[..path_id_len].to_vec();
                let revision = i64::from_be_bytes(data[path_id_len..].try_into().ok()?);
                Some(PathRevision { path_id, revision })
            })
            .collect()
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
