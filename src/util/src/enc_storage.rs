//! Flat-file store for encrypted chunk blobs.
//!
//! [`EncryptedStorage`] stores chunks as individual files in a directory.
//! The filename is `<base32(chunk_id)>.lvchk` (RFC 4648 with padding), making
//! it safe on case-insensitive and FAT-based filesystems.
//!
//! **Note:** this storage does not itself encrypt or decrypt chunk data —
//! encryption is handled upstream by `librevault_core::encryption`.  The
//! "Encrypted" in the name refers to the fact that the blobs stored here are
//! already-encrypted ciphertexts.

use log::debug;
use std::fmt::{Display, Formatter};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::{fs, io};

/// A directory-backed store for encrypted chunk blobs.
#[derive(Debug)]
pub struct EncryptedStorage {
    root: PathBuf,
}

/// Errors returned by [`EncryptedStorage`] operations.
#[derive(Debug)]
pub enum StorageError {
    /// The requested chunk does not exist in the store.
    ChunkNotFound,
    /// An underlying I/O error occurred.
    IoError(io::Error),
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        StorageError::IoError(error)
    }
}

impl Display for StorageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

fn make_chunk_path(root: &Path, chunk_id: &[u8]) -> PathBuf {
    let mut filename = base32::encode(base32::Alphabet::RFC4648 { padding: true }, chunk_id);
    filename += ".lvchk";

    root.join(filename)
}

impl EncryptedStorage {
    /// Create an `EncryptedStorage` backed by `root`.
    ///
    /// `root` must already exist; this constructor does not create it.
    pub fn new(root: &Path) -> Self {
        debug!("Creating EncryptedStorage with path: {:?}", root);
        EncryptedStorage {
            root: root.to_path_buf(),
        }
    }

    /// Return `true` if a blob for `chunk_id` is present on disk.
    pub fn have_chunk(&self, chunk_id: &[u8]) -> bool {
        make_chunk_path(&self.root, chunk_id).exists()
    }

    /// Read and return the full blob for `chunk_id`.
    ///
    /// Returns [`StorageError::ChunkNotFound`] if the file does not exist.
    pub fn get_chunk(&self, chunk_id: &[u8]) -> Result<Vec<u8>, StorageError> {
        let mut f = match fs::File::open(make_chunk_path(&*self.root, chunk_id)) {
            Ok(f) => f,
            Err(_) => return Err(StorageError::ChunkNotFound),
        };
        let mut data = vec![];
        f.read_to_end(&mut data)?;
        Ok(data)
    }

    /// Write `data` as the blob for `chunk_id`, overwriting any existing file.
    pub fn put_chunk(&self, chunk_id: &[u8], data: &[u8]) {
        let mut f = fs::File::create(make_chunk_path(&*self.root, chunk_id)).unwrap();
        let _ = f.write_all(data);
        debug!("Chunk {} pushed into EncStorage", hex::encode(chunk_id));
    }

    /// Delete the blob for `chunk_id`.  Silently ignores a missing file.
    pub fn remove_chunk(&self, chunk_id: &[u8]) {
        let _ = fs::remove_file(make_chunk_path(&*self.root, chunk_id));
        debug!("Chunk {} removed from EncStorage", hex::encode(chunk_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let temp = tempfile::tempdir().unwrap();
        let storage = EncryptedStorage::new(temp.path());
        let chunk_id = b"12345";
        assert!(!storage.have_chunk(chunk_id));
        let data = b"pdkfspfknwpef";
        storage.put_chunk(chunk_id, data);
        assert!(storage.have_chunk(chunk_id));

        assert_eq!(storage.get_chunk(chunk_id).unwrap(), data);

        storage.remove_chunk(chunk_id);
        assert!(!storage.have_chunk(chunk_id));
    }
}
