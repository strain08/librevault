//! Persistent libp2p peer identity.
//!
//! [`IdentityKeeper`] manages an Ed25519 keypair that is stored on disk in
//! libp2p protobuf encoding.  The keypair is the node's long-term peer ID —
//! losing it means becoming a new peer to the network.

use std::fs;
use std::path::{Path, PathBuf};

use libp2p_identity::Keypair;
use tracing::info;

/// Manages the node's persistent Ed25519 keypair on disk.
pub struct IdentityKeeper {
    identity_path: PathBuf,
}

impl IdentityKeeper {
    /// Create an `IdentityKeeper` that reads/writes `identity_path`.
    ///
    /// The file is not read at construction time; use [`get`](Self::get) or
    /// [`try_get`](Self::try_get) to load the keypair.
    pub fn new(identity_path: &Path) -> Self {
        Self {
            identity_path: identity_path.into(),
        }
    }

    /// Generate a fresh Ed25519 keypair, persist it to disk, and return it.
    ///
    /// Overwrites any previously stored keypair at `identity_path`.
    pub fn generate(&self) -> Keypair {
        let keypair = Keypair::generate_ed25519();
        fs::write(&self.identity_path, keypair.to_protobuf_encoding().unwrap()).unwrap();
        info!("Generated new identity in \"{:?}\"", &self.identity_path);
        keypair
    }

    /// Load the keypair from disk, returning `None` if the file is missing or corrupt.
    pub fn try_get(&self) -> Option<Keypair> {
        let proto = fs::read(&self.identity_path).ok()?;
        Keypair::from_protobuf_encoding(&proto).ok()
    }

    /// Load the keypair from disk, generating and persisting a new one if absent.
    pub fn get(&self) -> Keypair {
        self.try_get().unwrap_or_else(|| self.generate())
    }
}
