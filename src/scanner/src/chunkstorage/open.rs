//! [`OpenStorage`] — serve chunks from already-synced files on disk.
//!
//! `OpenStorage` reads plaintext chunk bytes directly from the user's synced
//! files rather than from the encrypted `.librevault/chunks/` store.  It is
//! used for:
//!
//! - **Peer upload** — serving a chunk we already have on disk to a requesting
//!   peer (no decrypt step needed; the bytes are already plaintext from the
//!   perspective of the local machine).
//! - **Local integrity verification** — re-reading a chunk from disk and
//!   verifying its hash confirms the synced file has not been corrupted since
//!   indexing.
//!
//! # Data-safety (Rule 3)
//!
//! [`ChunkProvider::get`] **always** verifies the BLAKE3 hash of the returned
//! bytes against the stored plaintext hash before returning them.  A mismatch
//! returns [`ChunkStorageError::HashMismatch`] — the caller must discard the
//! result and not serve corrupted data to peers.
//!
//! # Read-only
//!
//! `OpenStorage` has no write path.  Chunks become available here
//! automatically once the assembler materializes a file — `MaterializedFolder`
//! records the on-disk location and `OpenStorage` surfaces it through the
//! `ChunkProvider` interface.
//!
//! C++ reference: `src/daemon/folder/chunk/OpenStorage.cpp`

use std::sync::Arc;

use async_trait::async_trait;
use librevault_core::indexer::reference::ReferenceExt;
use librevault_core::proto::ReferenceHash;

use crate::chunkstorage::{ChunkLocationHint, ChunkProvider, ChunkStorageError, QueryResult};
use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;

/// Read-only chunk provider backed by the local synced-file tree.
///
/// Wraps a [`MaterializedFolder`] (SQLite location index + file reads) and
/// adds per-read hash verification required by Rule 3.
pub struct OpenStorage {
    materialized: Arc<MaterializedFolder>,
    dss: Arc<DataStreamStorage>,
}

impl OpenStorage {
    pub fn new(materialized: Arc<MaterializedFolder>, dss: Arc<DataStreamStorage>) -> Self {
        Self { materialized, dss }
    }

    /// Return `true` if the chunk is currently available on disk.
    ///
    /// Checks only the materialized index (SQLite) — does not read the file.
    /// A `true` result does not guarantee the file is unmodified; call
    /// [`ChunkProvider::get`] and verify the hash for integrity checking.
    pub async fn has_chunk(&self, hash: &ReferenceHash) -> bool {
        self.materialized.has_chunk(hash).await
    }
}

#[async_trait]
impl ChunkProvider for OpenStorage {
    /// Read chunk bytes from the synced file and verify the plaintext hash.
    ///
    /// Returns `Ok(result)` only when the bytes match the stored hash.
    /// Returns [`ChunkStorageError::HashMismatch`] if the file content has
    /// changed since indexing — the caller must not serve corrupted data.
    async fn get(
        &self,
        hash: &ReferenceHash,
        hint: Option<ChunkLocationHint>,
    ) -> Result<QueryResult, ChunkStorageError> {
        // Read plaintext bytes from the on-disk file via the materialized index.
        let result = self.materialized.get(hash, hint).await?;

        // Rule 3 — verify BLAKE3(plaintext) == stored chunk_pt before serving.
        let chunk_md = self
            .dss
            .get_chunk_md(hash)
            .ok_or(ChunkStorageError::ChunkNotFound)?;
        let expected_pt_hash = chunk_md
            .chunk_pt
            .ok_or(ChunkStorageError::ChunkNotFound)?;
        let actual_hash = ReferenceHash::from_serialized(&result.chunk);
        if actual_hash != expected_pt_hash {
            return Err(ChunkStorageError::HashMismatch);
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use librevault_core::indexer::chunk_metadata::ChunkMetadataIndexer;
    use librevault_core::indexer::reference::ReferenceMaker;
    use librevault_core::path::PointerPath;
    use librevault_core::proto::{ChunkMetadata, ReferenceHash};
    use migration::{Migrator, MigratorTrait};
    use rocksdb::{Options, DB};
    use sea_orm::{ConnectOptions, Database};
    use tempfile::TempDir;

    use crate::chunkstorage::materialized::MaterializedFolder;
    use crate::chunkstorage::{ChunkProvider, ChunkStorageError};
    use crate::datastream_storage::DataStreamStorage;
    use crate::object_storage::ObjectMetadataStorage;

    use super::OpenStorage;

    async fn setup() -> (TempDir, Arc<DB>, Arc<sea_orm::DatabaseConnection>) {
        let dir = TempDir::new().unwrap();

        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(DB::open(&opts, dir.path().join("test.rdb")).unwrap());

        let sqlite_path = dir.path().join("test.db3");
        let _ = std::fs::File::create(&sqlite_path);
        let url = format!("sqlite:{}", sqlite_path.to_str().unwrap());
        let mut conn_opts = ConnectOptions::new(url);
        conn_opts.sqlx_logging(false);
        let rdb = Arc::new(Database::connect(conn_opts).await.unwrap());
        Migrator::up(&*rdb, None).await.unwrap();

        (dir, db, rdb)
    }

    fn make_materialized(
        dir: &TempDir,
        db: Arc<DB>,
        rdb: Arc<sea_orm::DatabaseConnection>,
        dss: Arc<DataStreamStorage>,
    ) -> Arc<MaterializedFolder> {
        Arc::new(MaterializedFolder::new(
            dir.path(),
            db.clone(),
            rdb,
            dss,
            Arc::new(ObjectMetadataStorage::new(db)),
        ))
    }

    /// Materialize a fake chunk at a given path/offset and register it in SQLite + RocksDB.
    async fn register_chunk(
        plaintext: &[u8],
        rel_path: &str,
        offset: u64,
        root: &std::path::Path,
        rdb: &Arc<sea_orm::DatabaseConnection>,
        dss: &Arc<DataStreamStorage>,
        ms: &Arc<MaterializedFolder>,
    ) -> (ReferenceHash, ChunkMetadata) {
        let chunk_md = ChunkMetadata::compute_from_buf(plaintext, &[0u8; 32], 0);
        let (_, chunk_md_refh) = chunk_md.reference();

        // Store ChunkMetadata in RocksDB.
        dss.put_chunk_md(&chunk_md);

        // Record materialized location in SQLite.
        let pointer = PointerPath::from_path(&root.join(rel_path), root, false).unwrap();
        ms.assume_materialized_chunk(&**rdb, &chunk_md_refh, &chunk_md, &pointer, offset)
            .await;

        (chunk_md_refh, chunk_md)
    }

    #[tokio::test]
    async fn open_storage_get_verifies_hash_ok() {
        let (dir, db, rdb) = setup().await;
        let plaintext = b"hello, open storage!";

        std::fs::write(dir.path().join("synced.txt"), plaintext).unwrap();

        let dss = Arc::new(DataStreamStorage::new(db.clone()));
        let ms = make_materialized(&dir, db, rdb.clone(), dss.clone());

        let (chunk_md_refh, _) =
            register_chunk(plaintext, "synced.txt", 0, dir.path(), &rdb, &dss, &ms).await;

        let open = OpenStorage::new(ms, dss);

        assert!(open.has_chunk(&chunk_md_refh).await);
        let result = open.get(&chunk_md_refh, None).await.unwrap();
        assert_eq!(result.chunk.as_slice(), plaintext.as_slice());
    }

    #[tokio::test]
    async fn open_storage_has_chunk_false_for_unknown() {
        let (dir, db, rdb) = setup().await;
        let dss = Arc::new(DataStreamStorage::new(db.clone()));
        let ms = make_materialized(&dir, db, rdb, dss.clone());
        let open = OpenStorage::new(ms, dss);

        let unknown = ReferenceHash { multihash: vec![0u8; 34] };
        assert!(!open.has_chunk(&unknown).await);
    }

    #[tokio::test]
    async fn open_storage_get_returns_not_found_for_unknown() {
        let (dir, db, rdb) = setup().await;
        let dss = Arc::new(DataStreamStorage::new(db.clone()));
        let ms = make_materialized(&dir, db, rdb, dss.clone());
        let open = OpenStorage::new(ms, dss);

        let unknown = ReferenceHash { multihash: vec![0u8; 34] };
        let err = open.get(&unknown, None).await.unwrap_err();
        assert!(matches!(err, ChunkStorageError::ChunkNotFound));
    }

    #[tokio::test]
    async fn open_storage_get_detects_corrupted_file() {
        let (dir, db, rdb) = setup().await;
        let original = b"original content for integrity test";

        std::fs::write(dir.path().join("corrupted.txt"), original).unwrap();

        let dss = Arc::new(DataStreamStorage::new(db.clone()));
        let ms = make_materialized(&dir, db, rdb.clone(), dss.clone());

        let (chunk_md_refh, _) =
            register_chunk(original, "corrupted.txt", 0, dir.path(), &rdb, &dss, &ms).await;

        // Corrupt the file after indexing — same length to pass the seek/read,
        // different content to produce a different hash.
        std::fs::write(dir.path().join("corrupted.txt"), b"tampered!!!!!!!!!!!!!!!!!!!!!!!!!!!!").unwrap();

        let open = OpenStorage::new(ms, dss);
        let err = open.get(&chunk_md_refh, None).await.unwrap_err();
        assert!(
            matches!(err, ChunkStorageError::HashMismatch),
            "expected HashMismatch, got: {err:?}"
        );
    }
}
