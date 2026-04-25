//! Folder [`Secret`] — a three-tier cryptographic identity for a sync folder.
//!
//! Each folder is identified by an Ed25519 keypair.  From that single root key
//! three privilege levels are derived:
//!
//! | Variant | Type char | Can sign | Can decrypt | Can verify |
//! |---------|-----------|----------|-------------|------------|
//! | [`Secret::Signer`] | `A` | ✓ | ✓ | ✓ |
//! | [`Secret::Decrypter`] | `B` | — | ✓ | ✓ |
//! | [`Secret::Verifier`] | `C` | — | — | ✓ |
//!
//! The symmetric key (used for AES-256-GCM-SIV chunk encryption) is derived
//! from the Ed25519 private key via SHA3-256.
//!
//! # String representation
//!
//! Secrets are serialized as `<type><version><base58-payload><luhn-digit>`,
//! e.g. `A2<payload><check>`.  The Luhn checksum uses the Base58 alphabet to
//! catch single-character transcription errors.

use std::fmt::{Debug, Display, Formatter};
use std::str::FromStr;

use ed25519_dalek_fiat::{Keypair, PublicKey, SecretKey, Signer, Verifier, PUBLIC_KEY_LENGTH};
use hex::ToHex;
use lazy_static::lazy_static;
use luhn::Luhn;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

lazy_static! {
    static ref LUHNGENERATOR: Luhn =
        Luhn::new("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz").unwrap();
}

/// Errors that can occur when parsing, deriving, or using a [`Secret`].
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone)]
pub enum SecretError {
    /// The input string was too short or malformed to extract type/version/payload.
    ParseFailed,
    /// The version character (position 1) is not `'2'`.
    InvalidVersion,
    /// The Luhn check digit did not match.
    ChecksumError {
        secret: String,
        expected: char,
        computed: char,
        payload: String,
    },
    /// Base58 decoding of the payload failed.
    Base58Error,
    /// A low-level cryptographic operation (key parsing, signing) failed.
    CryptoError,
    /// The type character (position 0) is not `'A'`, `'B'`, or `'C'`.
    InvalidType,
    /// The operation requires a privilege level not available on this variant
    /// (e.g. calling [`Secret::sign`] on a `Verifier`).
    DeriveError,
    /// The provided signature bytes cannot be decoded as an Ed25519 signature.
    InvalidSignatureFormat,
}

impl Display for SecretError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

/// A folder secret at one of three privilege levels.
///
/// Create a fresh full secret with [`Secret::random`], then hand out derived
/// lower-privilege variants via [`Secret::derive`] (use `'B'` or `'C'`).
///
/// Implements [`Display`] / [`FromStr`] for human-readable Base58 strings,
/// and [`serde`] via those same conversions.
#[derive(Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Secret {
    /// Full-privilege secret: sign, decrypt, and verify.  Serialized as `A2…`.
    Signer {
        private_key: SecretKey,
        /// SHA3-256 of the private key bytes; used as the AES-256-GCM-SIV key.
        symmetric_key: Vec<u8>,
        public_key: PublicKey,
    },
    /// Read-only secret: decrypt and verify, but not sign.  Serialized as `B2…`.
    Decrypter {
        symmetric_key: Vec<u8>,
        public_key: PublicKey,
    },
    /// Verify-only secret: check signatures, but no access to plaintext.  Serialized as `C2…`.
    Verifier {
        public_key: PublicKey,
    },
}

const CURRENT_VERSION: char = '2';

impl Default for Secret {
    fn default() -> Self {
        Self::random()
    }
}

impl Secret {
    /// Generate a fresh [`Secret::Signer`] backed by a random Ed25519 keypair.
    pub fn random() -> Self {
        let mut rng = OsRng::default();
        let keypair: Keypair = Keypair::generate(&mut rng);

        Secret::Signer {
            symmetric_key: Sha3_256::digest(&keypair.secret.to_bytes()).to_vec(),
            public_key: keypair.public,
            private_key: keypair.secret,
        }
    }

    fn get_private_key(&self) -> Result<&SecretKey, SecretError> {
        match self {
            Secret::Signer { private_key, .. } => Ok(private_key),
            _ => Err(SecretError::DeriveError),
        }
    }

    /// Return the AES-256-GCM-SIV symmetric key.
    ///
    /// Available on `Signer` and `Decrypter` variants; returns
    /// [`SecretError::DeriveError`] for `Verifier`.
    pub fn get_symmetric_key(&self) -> Result<&[u8], SecretError> {
        match self {
            Secret::Signer { symmetric_key, .. } | Secret::Decrypter { symmetric_key, .. } => {
                Ok(&symmetric_key)
            }
            _ => Err(SecretError::DeriveError),
        }
    }

    fn get_public_key(&self) -> Result<&PublicKey, SecretError> {
        match self {
            Secret::Signer { public_key, .. }
            | Secret::Decrypter { public_key, .. }
            | Secret::Verifier { public_key, .. } => Ok(public_key),
        }
    }

    /// Derive a secret at the requested privilege level.
    ///
    /// - `'A'` → [`Secret::Signer`] (same level; requires `self` to be `Signer`)
    /// - `'B'` → [`Secret::Decrypter`] (requires `self` to be `Signer`)
    /// - `'C'` → [`Secret::Verifier`] (available from any variant)
    ///
    /// Returns [`SecretError::DeriveError`] when the requested level is higher
    /// than what `self` holds, or when `ty` is not `'A'`, `'B'`, or `'C'`.
    pub fn derive(&self, ty: char) -> Result<Self, SecretError> {
        match ty {
            'A' => Ok(Secret::Signer {
                private_key: SecretKey::from_bytes(&self.get_private_key()?
                                                        .to_bytes())
                                                        .map_err(|_| SecretError::DeriveError)?,
                symmetric_key: self.get_symmetric_key()?.to_vec(),
                public_key: *self.get_public_key()?,
            }),
            'B' => Ok(Secret::Decrypter {
                symmetric_key: self.get_symmetric_key()?.to_vec(),
                public_key: *self.get_public_key()?,
            }),
            'C' => Ok(Secret::Verifier {
                public_key: *self.get_public_key()?,
            }),
            _ => Err(SecretError::DeriveError),
        }
    }

    /// Sign `message` with the Ed25519 private key.
    ///
    /// Returns a 64-byte signature, or [`SecretError::DeriveError`] if `self`
    /// is not a [`Secret::Signer`].
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SecretError> {
        let keypair = Keypair::from_bytes(
            &([
                self.get_private_key()?.to_bytes(),
                self.get_public_key()?.to_bytes(),
            ]
            .concat()),
        )
        .unwrap();
        Ok(keypair.sign(message).to_bytes().to_vec())
    }

    /// Verify that `signature` is a valid Ed25519 signature over `message`.
    ///
    /// Returns `Ok(true)` on success, `Ok(false)` if the signature is valid
    /// bytes but does not match, or an error if `signature` cannot be decoded.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, SecretError> {
        let signature = ed25519::Signature::from_bytes(signature)
            .ok()
            .ok_or(SecretError::InvalidSignatureFormat)?;
        Ok(self.get_public_key()?.verify(message, &signature).is_ok())
    }

    /// Compute an HMAC-SHA3-256 authentication token for the folder handshake.
    ///
    /// `token = HMAC-SHA3-256(symmetric_key, local_peer_id_bytes || remote_peer_id_bytes)`
    ///
    /// The asymmetry (local || remote vs remote || local in the reply) prevents
    /// reflection attacks.  Returns [`SecretError::DeriveError`] for
    /// [`Secret::Verifier`] (no symmetric key).
    pub fn compute_auth_token(
        &self,
        local_peer_id: &[u8],
        remote_peer_id: &[u8],
    ) -> Result<Vec<u8>, SecretError> {
        use hmac::{Hmac, KeyInit, Mac};
        type HmacSha3_256 = Hmac<sha3::Sha3_256>;

        let key = self.get_symmetric_key()?;
        let mut mac =
            HmacSha3_256::new_from_slice(key).map_err(|_| SecretError::CryptoError)?;
        mac.update(local_peer_id);
        mac.update(remote_peer_id);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    /// Derive a gossipsub topic ID: `hex(HMAC-SHA3-256(symmetric_key, topic_name))`.
    ///
    /// Topic IDs are opaque to unauthorized observers — a peer without the folder
    /// secret cannot enumerate which topics correspond to which folder.  Returns
    /// [`SecretError::DeriveError`] for [`Secret::Verifier`] (no symmetric key).
    pub fn derive_gossip_topic(&self, topic_name: &str) -> Result<String, SecretError> {
        use hmac::{Hmac, KeyInit, Mac};
        type HmacSha3_256 = Hmac<sha3::Sha3_256>;

        let key = self.get_symmetric_key()?;
        let mut mac = HmacSha3_256::new_from_slice(key).map_err(|_| SecretError::CryptoError)?;
        mac.update(topic_name.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    /// Return the folder identifier: SHA3-256 of the Ed25519 public key (32 bytes).
    pub fn get_id(&self) -> Vec<u8> {
        Sha3_256::digest(self.get_public_key().unwrap().as_bytes()).to_vec()
    }

    /// Return [`get_id`](Self::get_id) encoded as a lowercase hex string.
    pub fn get_id_hex(&self) -> String {
        self.get_id().encode_hex()
    }
}

impl Display for Secret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", String::from(self))
    }
}

impl Debug for Secret {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret(\"{self}\")")
    }
}

impl FromStr for Secret {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let secret_type = s.chars().next().ok_or(SecretError::ParseFailed)?;
        let secret_version = s.chars().nth(1).ok_or(SecretError::ParseFailed)?;
        let secret_payload = &s[2..s.len() - 1];
        let secret_luhn = &s.chars().nth_back(0).ok_or(SecretError::ParseFailed)?;

        if secret_version != CURRENT_VERSION {
            return Err(SecretError::InvalidVersion);
        }

        let decrypted_payload = bs58::decode(secret_payload)
            .into_vec()
            .ok()
            .ok_or(SecretError::Base58Error)?;
        let computed_luhn = LUHNGENERATOR.generate(&secret_payload).unwrap();
        if computed_luhn != *secret_luhn {
            return Err(SecretError::ChecksumError {
                secret: s.to_string(),
                computed: computed_luhn,
                expected: *secret_luhn,
                payload: secret_payload.to_string(),
            });
        }

        match secret_type {
            'A' => Ok({
                let private_key = SecretKey::from_bytes(&decrypted_payload)
                    .ok()
                    .ok_or(SecretError::CryptoError)?;
                Secret::Signer {
                    public_key: PublicKey::from(&private_key),
                    symmetric_key: Sha3_256::digest(&private_key.to_bytes()).to_vec(),
                    private_key,
                }
            }),
            'B' => Ok({
                let public_key =
                    PublicKey::from_bytes(secret_payload[0..PUBLIC_KEY_LENGTH].as_bytes())
                        .ok()
                        .ok_or(SecretError::CryptoError)?;
                let symmetric_key = secret_payload[PUBLIC_KEY_LENGTH..Sha3_256::output_size()]
                    .as_bytes()
                    .to_vec();
                Secret::Decrypter {
                    symmetric_key,
                    public_key,
                }
            }),
            'C' => Ok({
                Secret::Verifier {
                    public_key: PublicKey::from_bytes(&decrypted_payload)
                        .ok()
                        .ok_or(SecretError::CryptoError)?,
                }
            }),
            _ => Err(SecretError::InvalidType),
        }
    }
}

impl TryFrom<String> for Secret {
    type Error = SecretError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Secret::from_str(value.as_str())
    }
}

impl From<&Secret> for String {
    fn from(secret: &Secret) -> Self {
        let (ty, payload) = match secret {
            Secret::Signer { private_key, .. } => ('A', private_key.to_bytes().to_vec()),
            Secret::Decrypter {
                public_key,
                symmetric_key,
            } => ('B', {
                [&public_key.to_bytes()[..], symmetric_key.as_slice()].concat()
            }),
            Secret::Verifier { public_key } => ('C', public_key.to_bytes().to_vec()),
        };
        let encoded_payload = bs58::encode(payload).into_string();
        let luhn = LUHNGENERATOR.generate(&encoded_payload).unwrap();
        format!("{ty}{CURRENT_VERSION}{encoded_payload}{luhn}")
    }
}

impl From<Secret> for String {
    fn from(secret: Secret) -> Self {
        String::from(&secret)
    }
}

impl Clone for Secret {
    fn clone(&self) -> Self {
        match self {
            Secret::Signer {
                private_key,
                public_key,
                symmetric_key,
            } => Secret::Signer {
                private_key: SecretKey::from_bytes(&private_key.to_bytes()[..]).unwrap(),
                public_key: *public_key,
                symmetric_key: symmetric_key.clone(),
            },
            Secret::Decrypter {
                public_key,
                symmetric_key,
            } => Secret::Decrypter {
                public_key: *public_key,
                symmetric_key: symmetric_key.clone(),
            },
            Secret::Verifier { public_key } => Secret::Verifier {
                public_key: *public_key,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let secret = Secret::random();
        let serialized = secret.to_string();
        let parsed = Secret::from_str(serialized.as_str()).unwrap();
        let serialized_once_more = parsed.to_string();
        assert_eq!(serialized, serialized_once_more);
    }

    #[test]
    fn test_clone() {
        let secret1 = Secret::random();
        let secret2 = secret1.clone();
        assert_eq!(secret1.to_string(), secret2.to_string());
    }

    #[test]
    fn test_signverify_good() {
        let secret = Secret::random();
        let message = b"123123121";
        let signature = secret.sign(message).unwrap();
        assert!(secret.verify(message, &signature).unwrap());
    }

    #[test]
    fn test_signverify_bad() {
        let secret = Secret::random();
        let message = b"123123121";
        let signature = b"aojdasjod";
        assert_eq!(
            secret.verify(message, &*signature),
            Err(SecretError::InvalidSignatureFormat)
        );
    }
}
