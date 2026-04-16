use std::hash::{Hash, Hasher};

use prost::Message;

use crate::proto::ReferenceHash;

/// Encode a BLAKE3-256 digest as a self-describing multihash.
/// Wire format: [0x1e, 0x20, <32 bytes>]
///   0x1e — multicodec varint for blake3-256
///   0x20 — digest length (32) as varint
fn blake3_multihash(data: &[u8]) -> Vec<u8> {
    let digest = blake3::hash(data);
    let mut out = Vec::with_capacity(34);
    out.push(0x1e_u8);
    out.push(0x20_u8);
    out.extend_from_slice(digest.as_bytes());
    out
}

/// Extension methods on [`ReferenceHash`] for constructing and displaying hashes.
pub trait ReferenceExt {
    /// Hash `serialized` with BLAKE3-256 and wrap it as a multihash.
    fn from_serialized(serialized: &[u8]) -> Self;
    /// Return the multihash bytes as a lowercase hex string.
    fn hex(&self) -> String;
}

impl ReferenceExt for ReferenceHash {
    fn from_serialized(serialized: &[u8]) -> Self {
        Self {
            multihash: blake3_multihash(serialized),
        }
    }

    fn hex(&self) -> String {
        hex::encode(&self.multihash)
    }
}

/// Blanket trait that gives any Prost [`Message`] the ability to produce its own
/// content-addressable reference.
///
/// Implementors simply add `impl ReferenceMaker for MyMessage {}` — the
/// default body serializes the message and hashes it via [`ReferenceExt`].
pub trait ReferenceMaker: Message + Sized {
    /// Serialize `self` to bytes and compute its [`ReferenceHash`].
    ///
    /// Returns `(serialized_bytes, reference_hash)` so callers can store both
    /// without double-encoding.
    fn reference(&self) -> (Vec<u8>, ReferenceHash) {
        let serialized = self.encode_to_vec();
        let reference = ReferenceHash::from_serialized(&serialized);
        (serialized, reference)
    }
}

impl AsRef<[u8]> for ReferenceHash {
    fn as_ref(&self) -> &[u8] {
        &self.multihash
    }
}

impl Eq for ReferenceHash {}
impl Hash for ReferenceHash {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(self.multihash.as_slice())
    }
}
