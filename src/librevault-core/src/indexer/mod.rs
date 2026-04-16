//! Traits and helpers for building content-addressable metadata from filesystem entries.
//!
//! The indexer pipeline turns a file path into three proto messages:
//!
//! 1. [`ObjectMetadata`](crate::proto::ObjectMetadata) — file type, timestamps,
//!    permissions, and a reference to its [`DataStream`](crate::proto::DataStream).
//! 2. [`DataStream`](crate::proto::DataStream) — an ordered list of
//!    [`ChunkMetadata`](crate::proto::ChunkMetadata) references.
//! 3. [`ChunkMetadata`](crate::proto::ChunkMetadata) — size, plaintext hash,
//!    ciphertext hash, and encryption parameters for one CDC chunk.
//!
//! Content-addressable references (`ReferenceHash`) are BLAKE3-256 multihashes
//! computed over the serialized Protobuf bytes of the corresponding message
//! (see [`mod@reference`]).

use std::io;

use crate::path::NormalizationError;

pub mod chunk_metadata;
pub mod datastream;
pub mod object_metadata;
pub mod object_type;
pub mod reference;
pub mod snapshot;

/// Errors that can occur while indexing a filesystem entry.
#[derive(Debug)]
pub enum IndexingError {
    /// An I/O error occurred reading the file or its metadata.
    IoError(io::Error),
    /// The filesystem entry type (e.g. socket, FIFO) is not supported.
    UnsupportedType,
    /// The entry's path could not be normalized (not under root, or non-UTF-8).
    NormalizationError(NormalizationError),
    /// A filename or symlink target contained non-UTF-8 bytes.
    UnicodeError,
}

impl From<io::Error> for IndexingError {
    fn from(error: io::Error) -> Self {
        IndexingError::IoError(error)
    }
}

impl From<NormalizationError> for IndexingError {
    fn from(error: NormalizationError) -> Self {
        IndexingError::NormalizationError(error)
    }
}
