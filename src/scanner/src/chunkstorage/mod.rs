//! Chunk storage adapters.
//!
//! The port definitions ([`ChunkProvider`], [`ChunkSink`], [`ChunkStorageError`],
//! [`ChunkLocationHint`], [`QueryResult`]) live in `librevault_core::chunk` and
//! are re-exported here so the rest of `scanner` can import them from one place.
//!
//! Concrete adapters:
//! - [`enc`] — RocksDB-backed encrypted chunk store (at-rest ciphertext).
//! - [`materialized`] — SQLite-backed location index + plaintext reads from synced files.
//! - [`open`] — [`ChunkProvider`] with Rule-3 hash verification on top of [`materialized`].
//! - [`memory`] — in-flight cache for partially-downloaded chunks.
//! - [`chain`] — tries an ordered list of providers in sequence.

pub use librevault_core::chunk::{
    ChunkLocationHint, ChunkProvider, ChunkSink, ChunkStorageError, QueryResult,
};

pub mod chain;
pub mod enc;
pub mod materialized;
pub mod memory;
pub mod open;
