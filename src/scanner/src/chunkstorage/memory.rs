//! [`MemoryStorage`] — in-memory cache for in-flight downloaded chunks.
//!
//! Holds ciphertext chunks received from peers that have not yet been persisted
//! to `EncStorage`.  Sits above `EncStorage` in the `ChunkStorage` lookup chain
//! so the downloader can serve a chunk back to the assembler immediately after
//! receiving it, before the disk write completes.
//!
//! # Bounds
//!
//! The total size of cached chunks is capped at `max_bytes` (default 64 MiB,
//! configurable via `storage.memory_cache_mb`).  When inserting a new chunk
//! would exceed the budget, the oldest-inserted chunk is evicted (FIFO) until
//! there is room.  A single chunk larger than the full budget is still accepted —
//! it is stored alone and the next insertion will evict it.
//!
//! # Data-safety (Rule 3)
//!
//! [`ChunkSink::put`] verifies `BLAKE3(data) == hash` before inserting.
//! Any mismatch returns [`ChunkStorageError::HashMismatch`] and the data is
//! discarded — never stored.
//!
//! C++ reference: `src/daemon/folder/chunk/MemoryStorage.cpp`

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use librevault_core::indexer::reference::ReferenceExt;
use librevault_core::proto::ReferenceHash;

use crate::chunkstorage::{ChunkLocationHint, ChunkProvider, ChunkSink, ChunkStorageError, QueryResult};

/// Default size cap: 64 MiB (P7).
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;

struct Inner {
    chunks: HashMap<Vec<u8>, Vec<u8>>,
    order: VecDeque<Vec<u8>>,
    current_bytes: usize,
}

impl Inner {
    fn new() -> Self {
        Self { chunks: HashMap::new(), order: VecDeque::new(), current_bytes: 0 }
    }

    /// Evict oldest chunks (FIFO) until `current_bytes + needed <= max_bytes`
    /// or the store is empty.
    fn make_room(&mut self, needed: usize, max_bytes: usize) {
        while self.current_bytes + needed > max_bytes {
            let Some(key) = self.order.pop_front() else { break };
            if let Some(data) = self.chunks.remove(&key) {
                self.current_bytes -= data.len();
            }
        }
    }
}

/// In-memory cache for in-flight chunks.
///
/// The downloader writes received ciphertext chunks here; the assembler (or
/// uploader) reads them out.  Once a chunk has been persisted to `EncStorage`,
/// call [`MemoryStorage::evict`] to reclaim the in-memory budget immediately.
pub struct MemoryStorage {
    max_bytes: usize,
    inner: Mutex<Inner>,
}

impl MemoryStorage {
    pub fn new(max_bytes: usize) -> Self {
        Self { max_bytes, inner: Mutex::new(Inner::new()) }
    }

    pub fn with_default_budget() -> Self {
        Self::new(DEFAULT_MAX_BYTES)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().chunks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn current_bytes(&self) -> usize {
        self.inner.lock().unwrap().current_bytes
    }

    /// Remove a chunk from the cache and reclaim its byte budget.
    ///
    /// Called after a chunk has been persisted to `EncStorage` so that memory
    /// is freed before the FIFO eviction threshold is reached.
    pub fn evict(&self, hash: &ReferenceHash) {
        let mut inner = self.inner.lock().unwrap();
        let key: Vec<u8> = hash.as_ref().to_vec();
        if let Some(data) = inner.chunks.remove(&key) {
            inner.current_bytes -= data.len();
            inner.order.retain(|k| k != &key);
        }
    }
}

#[async_trait]
impl ChunkProvider for MemoryStorage {
    async fn get(
        &self,
        hash: &ReferenceHash,
        _hint: Option<ChunkLocationHint>,
    ) -> Result<QueryResult, ChunkStorageError> {
        match self.inner.lock().unwrap().chunks.get(hash.as_ref()) {
            Some(data) => Ok(QueryResult { chunk: data.clone(), hint: ChunkLocationHint::Empty }),
            None => Err(ChunkStorageError::ChunkNotFound),
        }
    }
}

#[async_trait]
impl ChunkSink for MemoryStorage {
    async fn put(&self, hash: &ReferenceHash, data: Vec<u8>) -> Result<(), ChunkStorageError> {
        // Rule 3 — verify BLAKE3(data) == hash before accepting.
        let actual = ReferenceHash::from_serialized(&data);
        if actual != *hash {
            return Err(ChunkStorageError::HashMismatch);
        }

        let mut inner = self.inner.lock().unwrap();
        let key: Vec<u8> = hash.as_ref().to_vec();

        if inner.chunks.contains_key(&key) {
            return Ok(());
        }

        inner.make_room(data.len(), self.max_bytes);
        inner.current_bytes += data.len();
        inner.order.push_back(key.clone());
        inner.chunks.insert(key, data);
        Ok(())
    }

    async fn has(&self, hash: &ReferenceHash) -> Result<bool, ChunkStorageError> {
        Ok(self.inner.lock().unwrap().chunks.contains_key(hash.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use librevault_core::indexer::reference::ReferenceExt;
    use librevault_core::proto::ReferenceHash;

    use crate::chunkstorage::{ChunkProvider, ChunkSink, ChunkStorageError};

    use super::MemoryStorage;

    fn make_chunk(data: &[u8]) -> (ReferenceHash, Vec<u8>) {
        let hash = ReferenceHash::from_serialized(data);
        (hash, data.to_vec())
    }

    #[tokio::test]
    async fn put_and_get_roundtrip() {
        let store = MemoryStorage::with_default_budget();
        let (hash, data) = make_chunk(b"hello memory storage");

        store.put(&hash, data.clone()).await.unwrap();

        let result = store.get(&hash, None).await.unwrap();
        assert_eq!(result.chunk, data);
    }

    #[tokio::test]
    async fn has_returns_false_for_unknown() {
        let store = MemoryStorage::with_default_budget();
        let unknown = ReferenceHash { multihash: vec![0u8; 34] };
        assert!(!store.has(&unknown).await.unwrap());
    }

    #[tokio::test]
    async fn get_returns_not_found_for_unknown() {
        let store = MemoryStorage::with_default_budget();
        let unknown = ReferenceHash { multihash: vec![0u8; 34] };
        let err = store.get(&unknown, None).await.unwrap_err();
        assert!(matches!(err, ChunkStorageError::ChunkNotFound));
    }

    #[tokio::test]
    async fn put_rejects_wrong_hash() {
        let store = MemoryStorage::with_default_budget();
        let (_, data) = make_chunk(b"real content");
        let (wrong_hash, _) = make_chunk(b"different content");

        let err = store.put(&wrong_hash, data).await.unwrap_err();
        assert!(matches!(err, ChunkStorageError::HashMismatch));
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn put_is_idempotent() {
        let store = MemoryStorage::with_default_budget();
        let (hash, data) = make_chunk(b"idempotent chunk");

        store.put(&hash, data.clone()).await.unwrap();
        store.put(&hash, data.clone()).await.unwrap();

        assert_eq!(store.len(), 1);
        assert_eq!(store.current_bytes(), data.len());
    }

    #[tokio::test]
    async fn budget_evicts_oldest_on_overflow() {
        // Budget = 30 bytes; insert three 15-byte chunks → first should be evicted.
        let store = MemoryStorage::new(30);

        let (h1, d1) = make_chunk(b"chunk-one------"); // 15 bytes
        let (h2, d2) = make_chunk(b"chunk-two------"); // 15 bytes
        let (h3, d3) = make_chunk(b"chunk-three----"); // 15 bytes

        store.put(&h1, d1).await.unwrap();
        store.put(&h2, d2).await.unwrap();
        // Budget full; inserting h3 must evict h1 first.
        store.put(&h3, d3).await.unwrap();

        assert!(store.get(&h1, None).await.is_err(), "h1 should have been evicted");
        assert!(store.get(&h2, None).await.is_ok());
        assert!(store.get(&h3, None).await.is_ok());
        assert!(store.current_bytes() <= 30);
    }

    #[tokio::test]
    async fn explicit_evict_reclaims_budget() {
        let store = MemoryStorage::new(100);
        let (hash, data) = make_chunk(b"evict me please");

        store.put(&hash, data.clone()).await.unwrap();
        assert_eq!(store.current_bytes(), data.len());

        store.evict(&hash);

        assert!(store.is_empty());
        assert_eq!(store.current_bytes(), 0);
        assert!(store.get(&hash, None).await.is_err());
    }

    #[tokio::test]
    async fn oversized_chunk_accepted_alone() {
        // A chunk larger than the budget should still be stored (stored alone).
        let store = MemoryStorage::new(10);
        let (hash, data) = make_chunk(b"this chunk is larger than the budget");

        store.put(&hash, data.clone()).await.unwrap();
        assert_eq!(store.len(), 1);

        let result = store.get(&hash, None).await.unwrap();
        assert_eq!(result.chunk, data);
    }
}
