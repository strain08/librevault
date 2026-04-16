//! Chunk storage abstraction.
//!
//! [`ChunkProvider`] is the read-side interface: given a [`ReferenceHash`]
//! (ciphertext hash) and an optional location hint, return the raw chunk bytes.
//!
//! The only current implementation is [`materialized::MaterializedFolder`],
//! which reads chunks directly from already-synced files on disk.  Future
//! implementations will add an encrypted on-disk store and an in-memory cache.

use std::error::Error;
use std::path::PathBuf;

use librevault_core::proto::ReferenceHash;
use thiserror::Error as ThisError;

pub mod materialized;

#[derive(ThisError, Debug)]
pub enum ChunkStorageError {
    #[error("Chunk not found")]
    ChunkNotFound,
    #[error("Internal error: {0}")]
    InternalError(Box<dyn Error + Send>),
}

impl From<rocksdb::Error> for ChunkStorageError {
    fn from(value: rocksdb::Error) -> Self {
        Self::InternalError(Box::new(value))
    }
}

impl From<prost::DecodeError> for ChunkStorageError {
    fn from(value: prost::DecodeError) -> Self {
        Self::InternalError(Box::new(value))
    }
}

/// A hint that tells a [`ChunkProvider`] where to find chunk bytes without a
/// full database lookup.
#[derive(Default)]
pub enum ChunkLocationHint {
    /// No hint available; the provider must locate the chunk itself.
    #[default]
    Empty,
    /// The chunk is at a known byte range inside a materialized (synced) file.
    MaterializedLocation {
        path: PathBuf,
        offset: u64,
        length: usize,
    },
}

/// Result of a [`ChunkProvider::get`] call.
#[derive(Default)]
pub struct QueryResult {
    /// Raw chunk bytes (plaintext after decryption, or ciphertext — depends on the provider).
    pub chunk: Vec<u8>,
    /// The location hint that was used to retrieve the chunk.
    pub hint: ChunkLocationHint,
}

/// Async interface for retrieving chunk bytes by their ciphertext hash.
#[async_trait::async_trait]
pub trait ChunkProvider {
    /// Retrieve the chunk identified by `hash`.
    ///
    /// `hint` may be passed when the caller already knows the physical
    /// location; the provider is free to ignore it and fall back to a lookup.
    async fn get(
        &self,
        hash: &ReferenceHash,
        hint: Option<ChunkLocationHint>,
    ) -> Result<QueryResult, ChunkStorageError>;
}
