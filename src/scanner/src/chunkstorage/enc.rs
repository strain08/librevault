//! [`EncStorage`] — RocksDB-backed encrypted chunk store.
//!
//! Chunks are stored as serialized [`EncryptedData`] protobuf messages keyed by
//! the [`ChunkMetadata`] reference hash.  The symmetric key is derived from the
//! folder [`Secret`] (requires at least `Decrypter` / type-B level).
//!
//! # Data-safety (Rule 3)
//!
//! [`ChunkSink::put`] encrypts plaintext bytes received from the downloader and
//! persists ciphertext.  [`ChunkProvider::get`] decrypts on read and returns
//! plaintext ready for file assembly.  Neither path trusts the stored bytes
//! blindly — decryption authentication (AES-GCM-SIV tag) acts as the integrity
//! check on read.
//!
//! # Secret level requirement
//!
//! `get` and `put` both require the symmetric key.  Constructing `EncStorage`
//! with a `Verifier`-only (`C`) secret will succeed, but `get` and `put` will
//! return [`ChunkStorageError::InternalError`] at call time.  `has` is always
//! functional regardless of secret level.  A future `get_encrypted` /
//! `put_raw_encrypted` pair will enable storage-only nodes that hold ciphertext
//! without ever decrypting.
//!
//! C++ reference: `src/daemon/folder/chunk/EncStorage.cpp`

use std::sync::Arc;

use async_trait::async_trait;
use librevault_core::encryption::{EncryptedDataExt, Initialize};
use librevault_core::proto::meta::encryption_metadata::{AesGcmSivAlgorithm, Algorithm};

use librevault_core::proto::meta::{EncryptedData, EncryptionMetadata};
use librevault_core::proto::ReferenceHash;
use librevault_core::secret::Secret;
use prost::Message;
use rocksdb::{DB, IteratorMode, PrefixRange, ReadOptions, WriteBatch};
use tracing::trace;

use crate::chunkstorage::{ChunkLocationHint, ChunkProvider, ChunkSink, ChunkStorageError, QueryResult};

const KEY_PREFIX: &str = "enc:";

pub struct EncStorage {
    db: Arc<DB>,
    secret: Secret,
}

impl EncStorage {
    pub fn new(db: Arc<DB>, secret: Secret) -> Self {
        Self { db, secret }
    }

    fn db_key(&self, hash: &ReferenceHash) -> Vec<u8> {
        let mut key = KEY_PREFIX.as_bytes().to_vec();
        key.extend_from_slice(hash.as_ref());
        key
    }

    /// Return the raw serialized [`EncryptedData`] bytes for `hash`, or `None`
    /// if not present.  Does not decrypt — intended for future storage-node use.
    pub fn get_raw(&self, hash: &ReferenceHash) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        self.db
            .get(self.db_key(hash))
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))
    }

    /// Return all chunk-metadata reference hashes currently stored (for GC).
    pub fn iter_all_refs(&self) -> Vec<ReferenceHash> {
        let prefix = KEY_PREFIX.as_bytes();
        let mut opts = ReadOptions::default();
        opts.set_prefix_same_as_start(true);
        opts.set_iterate_range(PrefixRange(KEY_PREFIX));
        let iter = self.db.iterator_opt(
            IteratorMode::From(prefix, rocksdb::Direction::Forward),
            opts,
        );
        iter.filter_map(|item| {
            let (key, _) = item.ok()?;
            if !key.starts_with(prefix) {
                return None;
            }
            let hash_bytes = key[prefix.len()..].to_vec();
            Some(ReferenceHash { multihash: hash_bytes })
        })
        .collect()
    }

    /// Write multiple encrypted chunks in a single [`WriteBatch`], skipping any
    /// that are already stored (idempotent per item).  Each item is verified via
    /// AES-GCM-SIV tag before being added to the batch (Rule 3).
    ///
    /// Returns the [`ReferenceHash`]es of items that were actually written (i.e.
    /// not already present), so callers can evict those from in-flight RAM caches.
    pub fn put_many_raw(
        &self,
        items: &[(ReferenceHash, EncryptedData)],
    ) -> Result<Vec<ReferenceHash>, ChunkStorageError> {
        if items.is_empty() {
            return Ok(vec![]);
        }

        let sym_key = self.secret.get_symmetric_key().map_err(|_| {
            ChunkStorageError::InternalError(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "EncStorage::put_many_raw requires at least a Decrypter (B) secret",
            )))
        })?;

        let mut batch = WriteBatch::default();
        let mut written = Vec::with_capacity(items.len());

        for (hash, data) in items {
            let key = self.db_key(hash);
            if self.db.get(&key).map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?.is_some() {
                continue;
            }
            let _ = data.decrypt(&sym_key).ok_or(ChunkStorageError::HashMismatch)?;
            batch.put(&key, data.encode_to_vec());
            written.push(hash.clone());
        }

        if !written.is_empty() {
            self.db.write(batch).map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?;
            trace!("EncStorage::put_many_raw wrote {} chunks", written.len());
        }

        Ok(written)
    }

    pub fn delete(&self, hash: &ReferenceHash) -> Result<(), ChunkStorageError> {
        self.db
            .delete(self.db_key(hash))
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))
    }

    /// Delete a batch of chunks in a single [`WriteBatch`], then compact the
    /// `enc:` key range so RocksDB reclaims SST space promptly.
    pub async fn delete_batch_and_compact(&self, refs: &[ReferenceHash]) -> Result<(), ChunkStorageError> {
        if refs.is_empty() {
            return Ok(());
        }
        let mut batch = WriteBatch::default();
        for r in refs {
            batch.delete(self.db_key(r));
        }
        self.db.write(batch).map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?;
        trace!("EncStorage::delete_batch_and_compact evicted {} chunks", refs.len());

        // Compact only the enc: key range so RocksDB reclaims SST space.
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || {
            db.compact_range(Some(KEY_PREFIX.as_bytes()), Some(b"enc;"));
        })
        .await
        .ok();

        Ok(())
    }
}

#[async_trait]
impl ChunkProvider for EncStorage {
    async fn get(
        &self,
        hash: &ReferenceHash,
        _hint: Option<ChunkLocationHint>,
    ) -> Result<QueryResult, ChunkStorageError> {
        let key = self.secret.get_symmetric_key().map_err(|_| {
            ChunkStorageError::InternalError(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "EncStorage::get requires at least a Decrypter (B) secret",
            )))
        })?;

        let raw = self
            .db
            .get(self.db_key(hash))
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?
            .ok_or(ChunkStorageError::ChunkNotFound)?;

        let enc_data = EncryptedData::decode(raw.as_slice())
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?;

        let plaintext = enc_data
            .decrypt(key)
            .ok_or(ChunkStorageError::HashMismatch)?;

        trace!("EncStorage::get {hash:?} -> {} bytes", plaintext.len());
        Ok(QueryResult { chunk: plaintext, hint: ChunkLocationHint::Empty })
    }

    async fn get_ciphertext(
        &self,
        hash: &ReferenceHash,
    ) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        let raw = self.get_raw(hash)?;
        if let Some(bytes) = raw {
            let enc_data = EncryptedData::decode(bytes.as_slice())
                .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?;
            Ok(Some(enc_data.ciphertext))
        } else {
            Ok(None)
        }
    }
}

#[async_trait]
impl ChunkSink for EncStorage {
    async fn put(&self, hash: &ReferenceHash, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        let key = self.db_key(hash);

        if self.db.get(&key).map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?.is_some() {
            return Ok(());
        }

        let sym_key = self.secret.get_symmetric_key().map_err(|_| {
            ChunkStorageError::InternalError(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "EncStorage::put requires at least a Decrypter (B) secret",
            )))
        })?;

        let metadata = EncryptionMetadata {
            kid: 0,
            algorithm: Some(Algorithm::AesGcmSiv(AesGcmSivAlgorithm::initialize())),
        };
        let enc_data = EncryptedData::encrypt(&data, sym_key, metadata);
        let serialized = enc_data.encode_to_vec();

        self.db
            .put(&key, serialized)
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?;

        trace!("EncStorage::put {hash:?} ({} plaintext bytes)", data.len());
        Ok(())
    }

    async fn put_raw(&self, hash: &ReferenceHash, data: EncryptedData) -> Result<(), ChunkStorageError> {
        let key = self.db_key(hash);

        if self.db.get(&key).map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?.is_some() {
            return Ok(());
        }

        let sym_key = self.secret.get_symmetric_key().map_err(|_| {
            ChunkStorageError::InternalError(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "EncStorage::put_raw requires at least a Decrypter (B) secret",
            )))
        })?;

        // Rule 3: verify integrity by decrypting before storing raw.
        // We cannot verify against `hash` because it's the ChunkMetadata hash, 
        // not the plaintext hash. The Downloader already verified Rule 3.
        let _plaintext = data.decrypt(sym_key).ok_or(ChunkStorageError::HashMismatch)?;

        let serialized = data.encode_to_vec();
        self.db
            .put(&key, serialized)
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?;

        trace!("EncStorage::put_raw {hash:?} ({} bytes ciphertext)", data.ciphertext.len());
        Ok(())
    }

    async fn has(&self, hash: &ReferenceHash) -> Result<bool, ChunkStorageError> {
        Ok(self
            .db
            .get(self.db_key(hash))
            .map_err(|e| ChunkStorageError::InternalError(Box::new(e)))?
            .is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use librevault_core::indexer::reference::ReferenceExt;
    use librevault_core::proto::ReferenceHash;
    use librevault_core::secret::Secret;
    use rocksdb::{Options, DB};
    use tempfile::TempDir;

    use crate::chunkstorage::{ChunkProvider, ChunkSink, ChunkStorageError};

    use super::EncStorage;

    fn setup() -> (TempDir, EncStorage) {
        let dir = TempDir::new().unwrap();
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(DB::open(&opts, dir.path()).unwrap());
        let secret = Secret::random();
        (dir, EncStorage::new(db, secret))
    }

    fn make_chunk(data: &[u8]) -> (ReferenceHash, Vec<u8>) {
        (ReferenceHash::from_serialized(data), data.to_vec())
    }

    #[tokio::test]
    async fn roundtrip_encrypt_decrypt() {
        let (_dir, store) = setup();
        let (hash, data) = make_chunk(b"hello encrypted storage");

        store.put(&hash, data.clone()).await.unwrap();
        let result = store.get(&hash, None).await.unwrap();
        assert_eq!(result.chunk, data);
    }

    #[tokio::test]
    async fn get_returns_not_found_for_missing() {
        let (_dir, store) = setup();
        let (hash, _) = make_chunk(b"not stored");
        let err = store.get(&hash, None).await.unwrap_err();
        assert!(matches!(err, ChunkStorageError::ChunkNotFound));
    }

    #[tokio::test]
    async fn put_is_idempotent() {
        let (_dir, store) = setup();
        let (hash, data) = make_chunk(b"idempotent chunk");
        store.put(&hash, data.clone()).await.unwrap();
        store.put(&hash, data.clone()).await.unwrap();
        let result = store.get(&hash, None).await.unwrap();
        assert_eq!(result.chunk, data);
    }

    #[tokio::test]
    async fn has_returns_false_before_put() {
        let (_dir, store) = setup();
        let (hash, _) = make_chunk(b"absent");
        assert!(!store.has(&hash).await.unwrap());
    }

    #[tokio::test]
    async fn has_returns_true_after_put() {
        let (_dir, store) = setup();
        let (hash, data) = make_chunk(b"present");
        store.put(&hash, data).await.unwrap();
        assert!(store.has(&hash).await.unwrap());
    }

    #[tokio::test]
    async fn different_chunks_stored_independently() {
        let (_dir, store) = setup();
        let (h1, d1) = make_chunk(b"chunk one");
        let (h2, d2) = make_chunk(b"chunk two");
        store.put(&h1, d1.clone()).await.unwrap();
        store.put(&h2, d2.clone()).await.unwrap();
        assert_eq!(store.get(&h1, None).await.unwrap().chunk, d1);
        assert_eq!(store.get(&h2, None).await.unwrap().chunk, d2);
    }

    #[tokio::test]
    async fn verifier_secret_get_returns_error() {
        let dir = TempDir::new().unwrap();
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(DB::open(&opts, dir.path()).unwrap());

        // Store a chunk using a full secret first.
        let full_secret = Secret::random();
        let store_full = EncStorage::new(db.clone(), full_secret.clone());
        let (hash, data) = make_chunk(b"secret level test");
        store_full.put(&hash, data).await.unwrap();

        // A Verifier cannot decrypt.
        let verifier = full_secret.derive('C').unwrap();
        let store_verifier = EncStorage::new(db, verifier);
        let err = store_verifier.get(&hash, None).await.unwrap_err();
        assert!(matches!(err, ChunkStorageError::InternalError(_)));
    }

    #[tokio::test]
    async fn verifier_secret_has_still_works() {
        let dir = TempDir::new().unwrap();
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(DB::open(&opts, dir.path()).unwrap());

        let full_secret = Secret::random();
        let store_full = EncStorage::new(db.clone(), full_secret.clone());
        let (hash, data) = make_chunk(b"has check");
        store_full.put(&hash, data).await.unwrap();

        let verifier = full_secret.derive('C').unwrap();
        let store_verifier = EncStorage::new(db, verifier);
        assert!(store_verifier.has(&hash).await.unwrap());
    }

    use super::*;

    #[tokio::test]
    async fn test_get_ciphertext_and_put_raw() {
        let temp = tempfile::tempdir().unwrap();
        let db = Arc::new(DB::open_default(temp.path()).unwrap());
        let secret = Secret::random();
        let enc = EncStorage::new(db.clone(), secret.clone());

        let data = b"hello ciphertext optimization".to_vec();
        // Use a "fake" metadata hash that is DIFFERENT from the plaintext hash.
        let meta_hash = ReferenceHash::from_serialized(b"fake metadata");
        let _plaintext_hash = ReferenceHash::from_serialized(&data);

        // 1. Put normal plaintext.
        enc.put(&meta_hash, data.clone()).await.unwrap();

        // 2. Get ciphertext.
        let ct = enc.get_ciphertext(&meta_hash).await.unwrap().expect("should have ciphertext");
        assert!(!ct.is_empty());
        assert_ne!(ct, data); // should be encrypted

        // 3. Clear DB and try put_raw.
        let temp2 = tempfile::tempdir().unwrap();
        let db2 = Arc::new(DB::open_default(temp2.path()).unwrap());
        let enc2 = EncStorage::new(db2, secret);

        // We need the full EncryptedData proto to call put_raw.
        let raw_proto = enc.get_raw(&meta_hash).unwrap().expect("should have raw proto");
        let enc_data = librevault_core::proto::EncryptedData::decode(raw_proto.as_slice()).unwrap();

        enc2.put_raw(&meta_hash, enc_data).await.unwrap();

        // 4. Verify we can get it back.
        let result = enc2.get(&meta_hash, None).await.unwrap();
        assert_eq!(result.chunk, data);

        let ct2 = enc2.get_ciphertext(&meta_hash).await.unwrap().expect("should have ciphertext");
        assert_eq!(ct, ct2); // should be the SAME ciphertext (no re-encryption)
    }
}
