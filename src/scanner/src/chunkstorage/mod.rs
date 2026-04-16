//! Chunk storage adapters.
//!
//! The port definitions ([`ChunkProvider`], [`ChunkSink`], [`ChunkStorageError`],
//! [`ChunkLocationHint`], [`QueryResult`]) live in `librevault_core::chunk` and
//! are re-exported here so the rest of `scanner` can import them from one place.
//!
//! Concrete adapters:
//! - [`materialized`] — reads plaintext chunks from already-synced files on disk.
//!
//! Future adapters (Phase 1.5+):
//! - `enc` — RocksDB-backed encrypted chunk store (implements both traits).
//! - `open` — serves plaintext from synced files to peers (read-only).
//! - `memory` — in-flight cache for partially-downloaded chunks.

pub use librevault_core::chunk::{
    ChunkLocationHint, ChunkProvider, ChunkSink, ChunkStorageError, QueryResult,
};

pub mod materialized;
