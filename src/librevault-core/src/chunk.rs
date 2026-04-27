//! Chunk storage traits and supporting types.
//!
//! Defines the **read** (`ChunkProvider`) and **write** (`ChunkSink`) ports for
//! chunk storage.  Concrete adapters (RocksDB `EncStorage`, filesystem
//! `OpenStorage`, in-memory cache) live in `scanner` and implement these traits.
//!
//! Placing the traits here — in the domain crate — lets `librevault-testutil`
//! provide a full `InMemoryChunkStore` implementation without depending on
//! `scanner`, breaking the circular-dependency that previously prevented it.
//!
//! # Data-safety contract (Rule 3)
//!
//! Implementations of [`ChunkSink::put`] **must** verify `SHA3(plaintext) ==
//! expected_hash` before persisting.  Any mismatch must return
//! [`ChunkStorageError::HashMismatch`] — never silently store corrupt data.
//! Implementations of [`ChunkProvider::get`] should verify on read as well.

use std::error::Error;
use std::path::PathBuf;

use async_trait::async_trait;
use thiserror::Error;

use crate::proto::meta::{EncryptedData, ReferenceHash};

/// Errors that chunk storage operations can produce.
#[derive(Error, Debug)]
pub enum ChunkStorageError {
    /// The requested chunk is not present in this store.
    #[error("Chunk not found")]
    ChunkNotFound,
    /// The stored (or received) bytes do not match the expected hash.
    /// Data must be discarded and re-requested — never passed downstream.
    #[error("Hash mismatch: stored data does not match expected hash")]
    HashMismatch,
    /// An unexpected I/O or serialisation error from the underlying store.
    /// Wrap with `Box::new(e)` at the call site.
    #[error("Internal error: {0}")]
    InternalError(Box<dyn Error + Send>),
}

/// An optional hint telling a [`ChunkProvider`] where to find chunk bytes
/// without a full index lookup.
///
/// Hints are a performance optimisation only — providers must fall back to a
/// lookup when the hint is absent or stale.
#[derive(Default, Debug)]
pub enum ChunkLocationHint {
    /// No hint; the provider must locate the chunk through its index.
    #[default]
    Empty,
    /// The chunk is at a known byte range inside an already-synced file.
    MaterializedLocation {
        path: PathBuf,
        offset: u64,
        length: usize,
    },
}

/// Result of a [`ChunkProvider::get`] call.
#[derive(Default, Debug)]
pub struct QueryResult {
    /// Raw chunk bytes.  Whether these are plaintext or ciphertext depends on
    /// the provider — callers must know what they asked for.
    pub chunk: Vec<u8>,
    /// The hint that was used to locate the chunk (for cache-updating callers).
    pub hint: ChunkLocationHint,
}

/// Read-side port for chunk storage.
///
/// Implemented by every storage tier: `MaterializedFolder` (plaintext from
/// synced files), `EncStorage` (ciphertext from disk), `MemoryStorage`
/// (in-flight cache), and `InMemoryChunkStore` (tests).
#[async_trait]
pub trait ChunkProvider: Send + Sync {
    /// Retrieve the chunk identified by `hash`.
    ///
    /// `hint` may be passed when the caller already knows the physical
    /// location; the provider is free to ignore it and fall back to a lookup.
    async fn get(
        &self,
        hash: &ReferenceHash,
        hint: Option<ChunkLocationHint>,
    ) -> Result<QueryResult, ChunkStorageError>;

    /// Retrieve the raw ciphertext identified by `hash`, if this provider
    /// holds ciphertext (e.g. `EncStorage`).
    ///
    /// Returns `Ok(None)` if the provider only holds plaintext.
    async fn get_ciphertext(
        &self,
        _hash: &ReferenceHash,
    ) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        Ok(None)
    }
}

/// Write-side port for chunk storage.
///
/// Implemented by storage tiers that accept inbound chunks: `EncStorage`
/// (persists ciphertext received from peers), `MemoryStorage` (in-flight
/// cache), and `InMemoryChunkStore` (tests).
///
/// # Data-safety contract
///
/// `put` implementations must hash-verify before writing (Rule 3).
/// `has` must not return `true` for a chunk that failed verification.
#[async_trait]
pub trait ChunkSink: Send + Sync {
    /// Persist `data` under `hash`.
    ///
    /// Implementations must verify the hash before storing and return
    /// [`ChunkStorageError::HashMismatch`] on failure.
    async fn put(&self, hash: &ReferenceHash, data: Vec<u8>) -> Result<(), ChunkStorageError>;

    /// Persist pre-encrypted `data` under `hash`.
    ///
    /// Implementations MUST still verify the hash (by decrypting) before storing.
    async fn put_raw(&self, _hash: &ReferenceHash, _data: EncryptedData) -> Result<(), ChunkStorageError> {
        Err(ChunkStorageError::InternalError(Box::new(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "put_raw not supported by this sink",
        ))))
    }

    /// Return `true` if a chunk for `hash` is already present and valid.
    async fn has(&self, hash: &ReferenceHash) -> Result<bool, ChunkStorageError>;
}
