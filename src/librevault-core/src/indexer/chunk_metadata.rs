//! Construction of [`ChunkMetadata`] from raw chunk bytes.

use crate::encryption::{EncryptedDataExt, Initialize};
use crate::indexer::reference::{ReferenceExt, ReferenceMaker};
use crate::proto::meta::encryption_metadata::{AesGcmSivAlgorithm, Algorithm};
use crate::proto::meta::{ChunkMetadata, EncryptedData, EncryptionMetadata, ReferenceHash};
use tracing::debug;

impl ReferenceMaker for ChunkMetadata {}

/// Build [`ChunkMetadata`] from raw chunk bytes.
pub trait ChunkMetadataIndexer: Sized {
    /// Compute the plaintext hash of `data` (BLAKE3-256 multihash of the raw bytes).
    ///
    /// Used for deduplication: two chunks with the same plaintext hash are
    /// identical regardless of which encryption key was used.
    fn compute_plaintext_hash(data: &[u8]) -> ReferenceHash;

    /// Encrypt `data` and assemble a complete [`ChunkMetadata`].
    ///
    /// - `key` — 32-byte AES-256-GCM-SIV key (the folder symmetric key).
    /// - `kid` — key identifier stored in the [`EncryptionMetadata`].
    ///
    /// Both the plaintext hash and the ciphertext hash are recorded so that
    /// deduplication can operate on plaintext while addressing uses ciphertext.
    fn compute_from_buf(data: &[u8], key: &[u8], kid: u32) -> Self;
}

impl ChunkMetadataIndexer for ChunkMetadata {
    fn compute_plaintext_hash(data: &[u8]) -> ReferenceHash {
        ReferenceHash::from_serialized(data)
    }

    fn compute_from_buf(data: &[u8], key: &[u8], kid: u32) -> Self {
        let algorithm = AesGcmSivAlgorithm::deterministic_from_plaintext(data);
        let encryption_metadata = EncryptionMetadata {
            algorithm: Some(Algorithm::AesGcmSiv(algorithm)),
            kid,
        };

        let encrypted_data = EncryptedData::encrypt(data, key, encryption_metadata);
        let ciphertext_hash = ReferenceHash::from_serialized(&encrypted_data.ciphertext);

        let plaintext_hash = Self::compute_plaintext_hash(data);

        debug!("New chunk size: {}, hash: {ciphertext_hash:?}", data.len());

        ChunkMetadata {
            chunk: Some(ciphertext_hash),
            chunk_pt: Some(plaintext_hash),
            encryption_metadata: encrypted_data.metadata,
            size: data.len() as u32,
        }
    }
}
