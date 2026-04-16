//! Test utilities for Librevault integration tests.
//!
//! This crate is a `dev-dependency` only — never import it in production code.
//!
//! # Provided helpers
//!
//! - [`make_secret`] — deterministic [`Secret`] from a u64 seed
//! - [`write_test_files`] — write a known fixture tree into a directory
//! - [`assert_dirs_equal`] — byte-for-byte comparison of two directory trees
//! - [`InMemoryChunkStore`] — simple `HashMap`-backed chunk store for tests
//!   that do not need RocksDB

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use ed25519_dalek_fiat::{PublicKey, SecretKey};
use librevault_core::secret::Secret;
use sha3::{Digest, Sha3_256};

/// Return a deterministic [`Secret::Signer`] derived from `seed`.
///
/// The seed is hashed via SHA3-256 to produce 32 bytes of private key
/// material.  The same seed always yields the same secret, making it
/// suitable for fixture blobs that need to be reproducible.
pub fn make_secret(seed: u64) -> Secret {
    let key_bytes: [u8; 32] = Sha3_256::digest(seed.to_le_bytes()).into();
    let private_key = SecretKey::from_bytes(&key_bytes).unwrap();
    let public_key = PublicKey::from(&private_key);
    let symmetric_key = Sha3_256::digest(&key_bytes).to_vec();
    Secret::Signer { private_key, public_key, symmetric_key }
}

/// Write a known fixture tree into `dir`:
///
/// ```text
/// <dir>/
///   hello.txt           — "Hello, world!\n"  (14 bytes)
///   empty.txt           — empty file          (0 bytes)
///   subdir/
///     data.bin          — 1.5 MiB deterministic content (exercises CDC chunking)
/// ```
///
/// The contents are fully deterministic so tests can assert on chunk hashes.
pub fn write_test_files(dir: &Path) {
    fs::write(dir.join("hello.txt"), b"Hello, world!\n").unwrap();
    fs::write(dir.join("empty.txt"), b"").unwrap();

    let subdir = dir.join("subdir");
    fs::create_dir_all(&subdir).unwrap();

    // 1.5 MiB: deterministic byte pattern — large enough to produce 3+ FastCDC chunks
    // at avg_size = 512 KiB.
    const SIZE: usize = 1024 * 1024 + 512 * 1024;
    let data: Vec<u8> = (0..SIZE).map(|i| (i ^ (i >> 8)) as u8).collect();
    fs::write(subdir.join("data.bin"), &data).unwrap();
}

/// Assert that two directory trees contain the same files with identical content.
///
/// Panics with a diff-like message on any mismatch (missing file, extra file,
/// or differing content).
pub fn assert_dirs_equal(a: &Path, b: &Path) {
    let a_files = collect_files(a);
    let b_files = collect_files(b);

    for (rel, a_bytes) in &a_files {
        match b_files.get(rel) {
            None => panic!("File {rel:?} is in {a:?} but missing from {b:?}"),
            Some(b_bytes) => assert_eq!(
                a_bytes, b_bytes,
                "File {rel:?} differs between {a:?} and {b:?}"
            ),
        }
    }

    for rel in b_files.keys() {
        if !a_files.contains_key(rel) {
            panic!("File {rel:?} is in {b:?} but missing from {a:?}");
        }
    }
}

/// Collect all files under `root` into a map from slash-normalised relative
/// path to file bytes.
fn collect_files(root: &Path) -> HashMap<String, Vec<u8>> {
    let mut files = HashMap::new();
    collect_recursive(root, root, &mut files);
    files
}

fn collect_recursive(root: &Path, dir: &Path, out: &mut HashMap<String, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_recursive(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap();
            // Normalise separator so the map is cross-platform comparable.
            let rel_str: String = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let contents = fs::read(&path).unwrap();
            out.insert(rel_str, contents);
        }
    }
}

/// A simple in-memory chunk store keyed by raw reference-hash bytes.
///
/// Does **not** implement `scanner::chunkstorage::ChunkProvider` — scanner
/// integration tests should add that `impl` locally, since `ChunkProvider`
/// lives in the `scanner` crate and `testutil` must not depend on it.
#[derive(Default)]
pub struct InMemoryChunkStore {
    chunks: HashMap<Vec<u8>, Vec<u8>>,
}

impl InMemoryChunkStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, key: Vec<u8>, data: Vec<u8>) {
        self.chunks.insert(key, data);
    }

    pub fn get(&self, key: &[u8]) -> Option<&Vec<u8>> {
        self.chunks.get(key)
    }

    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_secret_is_deterministic() {
        let s1 = make_secret(42);
        let s2 = make_secret(42);
        assert_eq!(s1.to_string(), s2.to_string());
    }

    #[test]
    fn make_secret_differs_per_seed() {
        let s1 = make_secret(1);
        let s2 = make_secret(2);
        assert_ne!(s1.to_string(), s2.to_string());
    }

    #[test]
    fn make_secret_can_sign_and_verify() {
        let secret = make_secret(0);
        let msg = b"hello test";
        let sig = secret.sign(msg).unwrap();
        assert!(secret.verify(msg, &sig).unwrap());
    }
}
