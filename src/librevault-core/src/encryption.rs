//! AES-256-GCM-SIV chunk encryption.
//!
//! [`EncryptedDataExt`] extends the Protobuf [`EncryptedData`] message with
//! `encrypt` / `decrypt` methods.  [`Initialize`] is used to generate a fresh
//! random nonce for each encryption call.
//!
//! # Algorithms
//!
//! Currently only `AesGcmSiv` (AES-256-GCM-SIV with a 12-byte random nonce)
//! is supported.  The algorithm choice and nonce are stored inside the
//! [`EncryptionMetadata`] embedded in each [`EncryptedData`] message, so
//! decryption is self-contained.

use crate::proto::meta::encryption_metadata::{AesGcmSivAlgorithm, Algorithm};
use crate::proto::meta::{EncryptedData, EncryptionMetadata};
use aes_gcm_siv::aead::Aead;
use aes_gcm_siv::{Aes256GcmSiv, Key, KeyInit, Nonce};
use rand::Rng;

impl AesGcmSivAlgorithm {
    pub fn deterministic_from_plaintext(plaintext: &[u8]) -> Self {
        let digest = blake3::hash(plaintext);
        let nonce = digest.as_bytes()[..12].to_vec();
        Self { nonce }
    }
}

/// Initialize an algorithm-parameters struct with fresh random values.
///
/// The only current implementation generates a 12-byte random nonce for
/// [`AesGcmSivAlgorithm`].
pub trait Initialize: Sized {
    /// Create a new instance populated with cryptographically random values.
    fn initialize() -> Self;
}

impl Initialize for AesGcmSivAlgorithm {
    fn initialize() -> Self {
        let mut nonce = vec![0u8; 12];
        rand::thread_rng().fill(&mut nonce[..]);
        Self { nonce }
    }
}

/// Extension methods on [`EncryptedData`] for encrypting and decrypting chunk bytes.
pub trait EncryptedDataExt: Sized {
    /// Encrypt `data` under `key` using the algorithm specified in `metadata`.
    ///
    /// The nonce must already be set in `metadata` (e.g. via
    /// [`Initialize::initialize`]).  Panics if `metadata` specifies an
    /// unsupported algorithm.
    fn encrypt(data: &[u8], key: &[u8], metadata: EncryptionMetadata) -> Self;

    /// Decrypt the ciphertext using `key` and the nonce stored in `self.metadata`.
    ///
    /// Returns `None` if authentication fails (wrong key or corrupted data).
    /// Panics if `metadata` is missing or specifies an unsupported algorithm.
    fn decrypt(&self, key: &[u8]) -> Option<Vec<u8>>;
}

impl EncryptedDataExt for EncryptedData {
    fn encrypt(data: &[u8], key: &[u8], metadata: EncryptionMetadata) -> Self {
        match &metadata.algorithm {
            Some(Algorithm::AesGcmSiv(AesGcmSivAlgorithm { nonce })) => {
                let key = Key::<Aes256GcmSiv>::from_slice(key);
                let cipher = Aes256GcmSiv::new(key);

                let nonce = Nonce::from_slice(nonce.as_slice());
                let ciphertext = cipher.encrypt(nonce, data).unwrap();

                Self {
                    metadata: Some(metadata),
                    ciphertext,
                }
            }
            _ => {
                panic!("Unsupported algorithm: {:?}", metadata.algorithm)
            }
        }
    }

    fn decrypt(&self, key: &[u8]) -> Option<Vec<u8>> {
        let Some(metadata) = &self.metadata else {
            panic!("Metadata is not set");
        };

        match &metadata.algorithm {
            Some(Algorithm::AesGcmSiv(AesGcmSivAlgorithm { nonce })) => {
                let key = Key::<Aes256GcmSiv>::from_slice(key);
                let cipher = Aes256GcmSiv::new(key);
                let nonce = Nonce::from_slice(nonce.as_slice());

                cipher.decrypt(nonce, &*self.ciphertext).ok()
            }
            _ => {
                panic!("Unsupported algorithm: {:?}", metadata.algorithm)
            }
        }
    }
}
