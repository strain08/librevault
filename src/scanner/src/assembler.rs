//! File assembler — reconstructs user files from indexed chunks.
//!
//! [`Assembler::assemble`] is the single enforcement point for data-safety
//! Rules 1, 2, 3, 6, and 7 on the write path:
//!
//! - **Rule 1** — Archives the existing file before any write begins.
//! - **Rule 2** — Writes via a temporary file in the same directory; renames atomically.
//! - **Rule 3** — Verifies each chunk's plaintext hash immediately after reading.
//! - **Rule 6** — Deletes the tmp file on any failure; never leaves partial files.
//! - **Rule 7** — Calls `assume_materialized` after a successful chunked assembly
//!   so the materialized index reflects the new on-disk layout.
//!
//! Three file size paths (P10):
//!
//! - **Empty** — create the file, no chunk reads.
//! - **Inline** — decrypt the `EncryptedData` blob stored in the metadata, write atomically.
//! - **Chunked** — stream chunks one at a time: read → hash-verify → write → rolling hash.
//!   No chunk accumulation in memory.
//!
//! # Precondition
//!
//! Before calling [`Assembler::assemble`] for a chunked file, the caller must have
//! stored the [`ObjectMetadata`], its [`DataStream`], and all referenced
//! [`ChunkMetadata`] records in RocksDB (via their respective storage structs).
//! The `assume_materialized` step reads from those stores.
//!
//! C++ reference: `AssemblerWorker.cpp`

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use filetime::{set_file_times, FileTime};
use librevault_core::encryption::EncryptedDataExt;
use librevault_core::indexer::reference::{ReferenceExt, ReferenceMaker};
use librevault_core::path::PointerPath;
use librevault_core::proto::object_metadata::{Content, ObjectType};
use librevault_core::proto::{DataStream, ObjectMetadata, ReferenceHash};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tracing::{debug, error, warn};

use crate::archive::{ArchiveError, Archiver};
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::materialized::MaterializedFolder;
use crate::chunkstorage::{ChunkProvider, ChunkStorageError};
use crate::datastream_storage::DataStreamStorage;
use crate::rdb::RocksDBObjectCRUD;

/// Monotonic counter for tmp-file name uniqueness (process-lifetime).
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Error, Debug)]
pub enum AssemblerError {
    #[error("I/O error for path {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Chunk storage error: {0}")]
    ChunkStorage(#[from] ChunkStorageError),
    #[error("Chunk hash mismatch while assembling {path:?}")]
    ChunkHashMismatch { path: PathBuf },
    #[error("Archive error: {0}")]
    Archive(#[from] ArchiveError),
    #[error("DataStream not found: {0:?}")]
    MissingDataStream(ReferenceHash),
    #[error("ChunkMetadata not found: {0:?}")]
    MissingChunkMetadata(ReferenceHash),
    #[error("Decryption failed for inline file {0:?}")]
    DecryptionFailed(PathBuf),
    #[error("Invalid path in ObjectMetadata")]
    InvalidPath,
}

/// Reconstructs user files from indexed chunks.
///
/// One `Assembler` per bucket, held behind `Arc`. All methods are async.
pub struct Assembler {
    root: PathBuf,
    archiver: Arc<Archiver>,
    chunk_provider: Arc<dyn ChunkProvider>,
    dss: Arc<DataStreamStorage>,
    ms: Arc<MaterializedFolder>,
    /// AES-256-GCM-SIV key used to decrypt inline file content.
    /// Placeholder `[0u8; 32]` until the folder `Secret` is threaded through in Phase 2.
    encryption_key: [u8; 32],
    /// When present, assembled chunks are evicted from EncStorage after a
    /// successful chunked assembly so OpenStorage (assembled file) takes over
    /// serving them.  Mirrors Resilio's behaviour of not keeping a permanent
    /// duplicate chunk cache on disk.
    enc_storage: Option<Arc<EncStorage>>,
}

impl Assembler {
    pub fn new(
        root: PathBuf,
        archiver: Arc<Archiver>,
        chunk_provider: Arc<dyn ChunkProvider>,
        dss: Arc<DataStreamStorage>,
        ms: Arc<MaterializedFolder>,
        encryption_key: [u8; 32],
        enc_storage: Option<Arc<EncStorage>>,
    ) -> Self {
        Self {
            root,
            archiver,
            chunk_provider,
            dss,
            ms,
            encryption_key,
            enc_storage,
        }
    }

    /// Reconstruct the file or directory described by `object`.
    ///
    /// Enforces all write-path data-safety rules. For non-file types (directory,
    /// symlink, deletion records) the method either creates the directory or
    /// returns immediately.
    pub async fn assemble(&self, object: &ObjectMetadata) -> Result<(), AssemblerError> {
        if object.r#type == ObjectType::File as i32 {
            self.assemble_file(object).await
        } else if object.r#type == ObjectType::Directory as i32 {
            self.assemble_directory(object).await
        } else if object.r#type == ObjectType::Deleted as i32 {
            self.assemble_deletion(object).await
        } else {
            Ok(())
        }
    }

    // ── File assembly ─────────────────────────────────────────────────────────

    async fn assemble_file(&self, object: &ObjectMetadata) -> Result<(), AssemblerError> {
        let rel_path = PointerPath::from(object.path.clone());
        let abs_path = rel_path
            .as_path(Some(&self.root))
            .map_err(|_| AssemblerError::InvalidPath)?;

        // Ensure all parent directories exist before any write.
        if let Some(parent) = abs_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_err(parent, e))?;
        }

        match &object.content {
            None => {
                // Empty file — Rule 1, then atomic create.
                self.archiver.archive(&abs_path)?;
                let tmp = tmp_path(&abs_path);
                if let Err(e) = tokio::fs::File::create(&tmp).await {
                    return Err(io_err(&tmp, e));
                }
                // Atomic rename (Rule 2).
                if let Err(e) = tokio::fs::rename(&tmp, &abs_path).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(io_err(&abs_path, e));
                }
                apply_file_times(&abs_path, object);
                debug!("Assembled empty file: {abs_path:?}");
            }

            Some(Content::InlineData(enc_data)) => {
                // Tiny file — decrypt the embedded blob, write atomically.
                let plaintext = enc_data
                    .decrypt(&self.encryption_key)
                    .ok_or_else(|| AssemblerError::DecryptionFailed(abs_path.clone()))?;

                // Rule 1 — archive before any write.
                self.archiver.archive(&abs_path)?;

                let tmp = tmp_path(&abs_path);
                match tokio::fs::write(&tmp, &plaintext).await {
                    Ok(()) => {}
                    Err(e) => {
                        let _ = tokio::fs::remove_file(&tmp).await;
                        return Err(io_err(&tmp, e));
                    }
                }
                if let Err(e) = tokio::fs::rename(&tmp, &abs_path).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(io_err(&abs_path, e));
                }
                apply_file_times(&abs_path, object);
                debug!(
                    "Assembled inline file: {abs_path:?} ({} bytes)",
                    plaintext.len()
                );
            }

            Some(Content::StreamRef(stream_ref)) => {
                // Chunked file — streaming path (P10).
                self.assemble_chunked(object, stream_ref.clone(), &abs_path)
                    .await?;

                // Rule 7 — update the materialized index so OpenStorage can later
                // serve these chunks from the assembled file.
                let (_, obj_refh) = object.reference();
                self.ms.assume_materialized(&obj_refh).await;

                // Evict chunks from EncStorage now that OpenStorage can serve them
                // from the assembled file.  Mirrors Resilio's post-assembly eviction
                // so we don't keep a permanent ~2× disk footprint.
                if let Some(enc) = &self.enc_storage {
                    let ds_opt: Option<DataStream> = self.dss.get_entity(stream_ref);
                    if let Some(ds) = ds_opt {
                        if let Err(e) = enc.delete_batch_and_compact(&ds.chunk_md).await {
                            warn!("EncStorage eviction failed for {abs_path:?}: {e}");
                        } else {
                            debug!(
                                chunks = ds.chunk_md.len(),
                                "evicted assembled chunks from EncStorage"
                            );
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn assemble_chunked(
        &self,
        object: &ObjectMetadata,
        stream_ref: ReferenceHash,
        abs_path: &Path,
    ) -> Result<(), AssemblerError> {
        let datastream: DataStream = self
            .dss
            .get_entity(&stream_ref)
            .ok_or_else(|| AssemblerError::MissingDataStream(stream_ref))?;

        // Rule 1 — archive any existing file before touching the target path.
        self.archiver.archive(abs_path)?;

        // Open tmp in the same directory for an atomic rename later (Rule 2).
        let tmp = tmp_path(abs_path);
        let tmp_file = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| io_err(&tmp, e))?;
        let mut writer = tokio::io::BufWriter::new(tmp_file);

        // Stream chunks one at a time — never hold all decrypted bytes in memory (P10).
        let write_result = self
            .write_chunks(&datastream.chunk_md, &mut writer, abs_path)
            .await;

        // Flush before rename regardless of result; ignore flush errors on failure path.
        let _ = writer.flush().await;
        drop(writer);

        match write_result {
            Ok(()) => {
                // Atomic rename (Rule 2).
                if let Err(e) = tokio::fs::rename(&tmp, abs_path).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(io_err(abs_path, e));
                }
                apply_file_times(abs_path, object);
                debug!("Assembled chunked file: {abs_path:?}");
                Ok(())
            }
            Err(e) => {
                // Rule 6 — delete the partial tmp file; never leave incomplete data.
                let _ = tokio::fs::remove_file(&tmp).await;
                error!("Assembly failed for {abs_path:?}: {e}");
                Err(e)
            }
        }
    }

    /// Write all chunks in `chunk_refs` to `writer`, verifying each plaintext hash (Rule 3).
    async fn write_chunks(
        &self,
        chunk_refs: &[ReferenceHash],
        writer: &mut tokio::io::BufWriter<tokio::fs::File>,
        abs_path: &Path,
    ) -> Result<(), AssemblerError> {
        for chunk_ref in chunk_refs {
            // Fetch plaintext bytes from the provider (one chunk at a time — P10).
            let result = self.chunk_provider.get(chunk_ref, None).await?;

            // Rule 3 — verify BLAKE3(plaintext_bytes) == stored chunk_pt hash.
            let chunk_md = self
                .dss
                .get_chunk_md(chunk_ref)
                .ok_or_else(|| AssemblerError::MissingChunkMetadata(chunk_ref.clone()))?;

            if let Some(expected_pt) = &chunk_md.chunk_pt {
                let actual = ReferenceHash::from_serialized(&result.chunk);
                if actual != *expected_pt {
                    warn!(
                        "Chunk hash mismatch (expected {:?}, got {:?}) while writing {abs_path:?}",
                        expected_pt.hex(),
                        actual.hex()
                    );
                    return Err(AssemblerError::ChunkHashMismatch {
                        path: abs_path.to_owned(),
                    });
                }
            }

            writer
                .write_all(&result.chunk)
                .await
                .map_err(|e| io_err(abs_path, e))?;
        }
        Ok(())
    }

    // ── Conflict copy ─────────────────────────────────────────────────────────

    /// Assemble a remote loser's content directly to `conflict_path` without
    /// touching the canonical path.
    ///
    /// Used when the local version wins a conflict: the remote loser's content
    /// is written to the conflict-copy path.  For inline and empty files the
    /// content is embedded in the metadata and can be written immediately.
    /// For chunked files the chunks may not be locally available, so only a
    /// warning is logged and `Ok(())` is returned (conflict copy is skipped).
    pub async fn assemble_conflict_copy(
        &self,
        loser: &ObjectMetadata,
        conflict_path: &Path,
    ) -> Result<(), AssemblerError> {
        if let Some(parent) = conflict_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_err(parent, e))?;
        }
        match &loser.content {
            None => {
                let tmp = tmp_path(conflict_path);
                if let Err(e) = tokio::fs::File::create(&tmp).await {
                    return Err(io_err(&tmp, e));
                }
                if let Err(e) = tokio::fs::rename(&tmp, conflict_path).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(io_err(conflict_path, e));
                }
            }
            Some(Content::InlineData(enc_data)) => {
                let plaintext = enc_data
                    .decrypt(&self.encryption_key)
                    .ok_or_else(|| AssemblerError::DecryptionFailed(conflict_path.to_owned()))?;
                let tmp = tmp_path(conflict_path);
                if let Err(e) = tokio::fs::write(&tmp, &plaintext).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(io_err(&tmp, e));
                }
                if let Err(e) = tokio::fs::rename(&tmp, conflict_path).await {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(io_err(conflict_path, e));
                }
            }
            Some(Content::StreamRef(_)) => {
                warn!(
                    "assemble_conflict_copy: chunked remote loser not yet supported \
                     (chunks may not be downloaded) — conflict copy skipped for {:?}",
                    conflict_path
                );
                return Ok(());
            }
        }
        debug!("Wrote remote conflict copy: {conflict_path:?}");
        Ok(())
    }

    /// Copy the current on-disk file at `abs_path` to `conflict_copy_dest`.
    ///
    /// Called when the local version is the *loser* in conflict resolution: the
    /// winner's content will be written to `abs_path` by the normal assemble
    /// path, and we preserve the local version at the conflict-copy location so
    /// the user can inspect or restore it.
    ///
    /// The conflict copy is written atomically (tmp → rename) in the same
    /// directory.  Returns `Ok(())` if the source file does not exist.
    pub async fn write_conflict_copy(
        &self,
        abs_path: &Path,
        conflict_copy_dest: &Path,
    ) -> Result<(), AssemblerError> {
        if !abs_path.exists() {
            return Ok(());
        }
        if let Some(parent) = conflict_copy_dest.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_err(parent, e))?;
        }
        let tmp = tmp_path(conflict_copy_dest);
        if let Err(e) = tokio::fs::copy(abs_path, &tmp).await {
            return Err(io_err(&tmp, e));
        }
        if let Err(e) = tokio::fs::rename(&tmp, conflict_copy_dest).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(io_err(conflict_copy_dest, e));
        }
        debug!("Wrote conflict copy: {conflict_copy_dest:?}");
        Ok(())
    }

    // ── Deletion ──────────────────────────────────────────────────────────────

    /// Apply a remote deletion: archive the local file/directory, removing it
    /// from the sync folder.  If the path is already gone, this is a no-op.
    async fn assemble_deletion(&self, object: &ObjectMetadata) -> Result<(), AssemblerError> {
        let rel_path = PointerPath::from(object.path.clone());
        let abs_path = rel_path
            .as_path(Some(&self.root))
            .map_err(|_| AssemblerError::InvalidPath)?;

        // archive() is a no-op when the path does not exist, and moves files/dirs
        // to trash (via fs::rename) when it does — satisfying Rule 1.
        self.archiver.archive(&abs_path)?;
        debug!("Applied deletion: {abs_path:?}");
        Ok(())
    }

    // ── Directory assembly ────────────────────────────────────────────────────

    async fn assemble_directory(&self, object: &ObjectMetadata) -> Result<(), AssemblerError> {
        let rel_path = PointerPath::from(object.path.clone());
        let abs_path = rel_path
            .as_path(Some(&self.root))
            .map_err(|_| AssemblerError::InvalidPath)?;

        tokio::fs::create_dir_all(&abs_path)
            .await
            .map_err(|e| io_err(&abs_path, e))?;

        debug!("Assembled directory: {abs_path:?}");
        Ok(())
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Build a unique temporary file path in the same directory as `target`.
///
/// Format: `<parent>/.librevault_tmp_<pid>_<counter>`
/// The tmp file is in the same directory so that `rename` is atomic on all
/// supported filesystems (same volume — Rule 2).
fn tmp_path(target: &Path) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let parent = target.parent().unwrap_or(Path::new("."));
    parent.join(format!(".librevault_tmp_{}_{}", std::process::id(), n))
}

/// Apply mtime and atime from `ObjectMetadata::filetimes` to the file at `path`.
///
/// Failures are logged as warnings and not propagated — a file with slightly
/// wrong timestamps is still a correctly assembled file.
fn apply_file_times(path: &Path, object: &ObjectMetadata) {
    let Some(ft) = &object.filetimes else { return };

    let to_file_time = |ns: i64| -> FileTime {
        // Use Euclidean division so that negative ns values (pre-epoch) produce a
        // non-negative nanosecond remainder.
        FileTime::from_unix_time(
            ns.div_euclid(1_000_000_000),
            ns.rem_euclid(1_000_000_000) as u32,
        )
    };

    let mtime = to_file_time(ft.mtime);
    let atime = to_file_time(ft.atime);
    if let Err(e) = set_file_times(path, atime, mtime) {
        warn!("Could not set file times on {path:?}: {e}");
    }
}

fn io_err(path: impl AsRef<Path>, source: std::io::Error) -> AssemblerError {
    AssemblerError::Io { path: path.as_ref().to_owned(), source }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use librevault_core::encryption::{EncryptedDataExt, Initialize};
    use librevault_core::indexer::chunk_metadata::ChunkMetadataIndexer;
    use librevault_core::indexer::reference::ReferenceMaker;
    use librevault_core::path::PointerPath;
    use librevault_core::proto::encryption_metadata::{AesGcmSivAlgorithm, Algorithm};
    use librevault_core::proto::object_metadata::{Content, FileTimes, ObjectType};
    use librevault_core::proto::{
        ChunkMetadata, DataStream, EncryptedData, EncryptionMetadata, ObjectMetadata,
    };
    use librevault_testutil::InMemoryChunkStore;
    use migration::{Migrator, MigratorTrait};
    use rocksdb::{Options, DB};
    use sea_orm::{ConnectOptions, Database};
    use tempfile::TempDir;

    use super::*;
    use crate::archive::ArchivePolicy;
    use crate::object_storage::ObjectMetadataStorage;

    // ── Test infrastructure ───────────────────────────────────────────────────

    async fn open_db(dir: &std::path::Path) -> (Arc<DB>, Arc<sea_orm::DatabaseConnection>) {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(DB::open(&opts, dir.join("test.rdb")).unwrap());

        let sqlite_path = dir.join("test.db3");
        let url = format!("sqlite://{}?mode=rwc", sqlite_path.to_str().unwrap());
        let mut conn_opts = ConnectOptions::new(url);
        conn_opts.sqlx_logging(false);
        let rdb = Arc::new(Database::connect(conn_opts).await.unwrap());
        Migrator::up(&*rdb, None).await.unwrap();

        (db, rdb)
    }

    fn make_assembler(
        target: &TempDir,
        db: Arc<DB>,
        rdb: Arc<sea_orm::DatabaseConnection>,
        provider: Arc<InMemoryChunkStore>,
        policy: ArchivePolicy,
    ) -> (Assembler, Arc<DataStreamStorage>, Arc<ObjectMetadataStorage>) {
        let dss = Arc::new(DataStreamStorage::new(db.clone()));
        let objstore = Arc::new(ObjectMetadataStorage::new(db.clone()));
        let ms = Arc::new(MaterializedFolder::new(
            target.path(),
            db,
            rdb,
            dss.clone(),
            objstore.clone(),
        ));
        let archiver = Arc::new(Archiver::new(target.path().to_owned(), policy));
        let asm = Assembler::new(
            target.path().to_owned(),
            archiver,
            provider,
            dss.clone(),
            ms,
            [0u8; 32],
            None,
        );
        (asm, dss, objstore)
    }

    fn make_object_meta(
        rel_path: &str,
        content: Option<Content>,
        obj_type: ObjectType,
    ) -> ObjectMetadata {
        let path = PointerPath::from_path(
            &std::path::Path::new(rel_path),
            &std::path::Path::new(""),
            false,
        )
        // PointerPath::from_path needs root; use a workaround for relative-only tests.
        .unwrap_or_else(|_| PointerPath::from(rel_path.as_bytes().to_vec()))
        .into_vec();

        ObjectMetadata {
            r#type: obj_type as i32,
            path,
            content,
            filetimes: Some(FileTimes { mtime: 0, atime: 0, crtime: 0 }),
            ..Default::default()
        }
    }

    fn encrypt_inline(plaintext: &[u8]) -> EncryptedData {
        let enc_meta = EncryptionMetadata {
            kid: 0,
            algorithm: Some(Algorithm::AesGcmSiv(AesGcmSivAlgorithm::initialize())),
        };
        EncryptedData::encrypt(plaintext, &[0u8; 32], enc_meta)
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn assembler_creates_empty_file() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());

        let (asm, _, _) = make_assembler(
            &target,
            db,
            rdb,
            store,
            ArchivePolicy::Trash { max_age_days: 0 },
        );

        let object = make_object_meta("empty.txt", None, ObjectType::File);
        asm.assemble(&object).await.unwrap();

        let path = target.path().join("empty.txt");
        assert!(path.exists(), "empty file must be created");
        assert_eq!(std::fs::read(&path).unwrap(), b"");
    }

    #[tokio::test]
    async fn assembler_writes_inline_file() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());

        let (asm, _, _) = make_assembler(
            &target,
            db,
            rdb,
            store,
            ArchivePolicy::Trash { max_age_days: 0 },
        );

        let plaintext = b"hello inline world";
        let enc = encrypt_inline(plaintext);
        let object =
            make_object_meta("note.txt", Some(Content::InlineData(enc)), ObjectType::File);

        asm.assemble(&object).await.unwrap();

        let result = std::fs::read(target.path().join("note.txt")).unwrap();
        assert_eq!(result, plaintext);
    }

    #[tokio::test]
    async fn assembler_writes_chunked_file() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());

        let chunk1 = b"first chunk content ".repeat(10);
        let chunk2 = b"second chunk content".repeat(10);

        let chunk_md1 = ChunkMetadata::compute_from_buf(&chunk1, &[0u8; 32], 0);
        let chunk_md2 = ChunkMetadata::compute_from_buf(&chunk2, &[0u8; 32], 0);
        let (_, refh1) = chunk_md1.reference();
        let (_, refh2) = chunk_md2.reference();

        // Populate InMemoryChunkStore with plaintext keyed by chunk_md_refh.
        store.insert(refh1.as_ref().to_vec(), chunk1.to_vec());
        store.insert(refh2.as_ref().to_vec(), chunk2.to_vec());

        let ds = DataStream { chunk_md: vec![refh1, refh2] };
        let (_, ds_refh) = ds.reference();

        let (asm, dss, objstore) = make_assembler(
            &target,
            db,
            rdb,
            store,
            ArchivePolicy::Trash { max_age_days: 0 },
        );

        // Store datastream and chunks so assume_materialized can read them.
        dss.put_datastream(&ds);
        dss.put_chunk_md(&chunk_md1);
        dss.put_chunk_md(&chunk_md2);

        let object = make_object_meta(
            "data.bin",
            Some(Content::StreamRef(ds_refh)),
            ObjectType::File,
        );
        // Store the object so assume_materialized can find it by refh.
        objstore.put_entity(&object);

        asm.assemble(&object).await.unwrap();

        let result = std::fs::read(target.path().join("data.bin")).unwrap();
        let mut expected = chunk1.to_vec();
        expected.extend_from_slice(&chunk2);
        assert_eq!(result, expected);
    }

    #[tokio::test]
    async fn assembler_archives_existing_file() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());

        // Pre-create a file at the target path.
        std::fs::write(target.path().join("doc.txt"), b"original content").unwrap();

        let (asm, _, _) = make_assembler(
            &target,
            db,
            rdb,
            store,
            ArchivePolicy::Trash { max_age_days: 0 },
        );

        let new_content = b"updated content";
        let enc = encrypt_inline(new_content);
        let object =
            make_object_meta("doc.txt", Some(Content::InlineData(enc)), ObjectType::File);

        asm.assemble(&object).await.unwrap();

        // New content must be at the target path.
        let written = std::fs::read(target.path().join("doc.txt")).unwrap();
        assert_eq!(written, new_content);

        // Original must be archived (Rule 1).
        let trash_dir = target
            .path()
            .join(".librevault")
            .join("trash")
            .join("doc.txt");
        let archived: Vec<_> = std::fs::read_dir(&trash_dir)
            .expect("trash directory must exist")
            .flatten()
            .collect();
        assert_eq!(archived.len(), 1, "original must have one archived copy");
        assert_eq!(
            std::fs::read(archived[0].path()).unwrap(),
            b"original content"
        );
    }

    #[tokio::test]
    async fn assembler_corrupt_chunk_leaves_no_partial_file() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());

        let real_content = b"real chunk content for this test";
        let chunk_md = ChunkMetadata::compute_from_buf(real_content, &[0u8; 32], 0);
        let (_, refh) = chunk_md.reference();

        // Inject corrupted bytes — hash won't match chunk_pt.
        let corrupted = b"CORRUPTED_BYTES_DO_NOT_MATCH_HASH";
        store.insert(refh.as_ref().to_vec(), corrupted.to_vec());

        let ds = DataStream { chunk_md: vec![refh] };
        let (_, ds_refh) = ds.reference();

        let (asm, dss, objstore) = make_assembler(
            &target,
            db,
            rdb,
            store,
            ArchivePolicy::Trash { max_age_days: 0 },
        );
        dss.put_datastream(&ds);
        dss.put_chunk_md(&chunk_md);

        let object = make_object_meta(
            "important.bin",
            Some(Content::StreamRef(ds_refh)),
            ObjectType::File,
        );
        objstore.put_entity(&object);

        let err = asm.assemble(&object).await;

        // Assembly must fail.
        assert!(
            matches!(err, Err(AssemblerError::ChunkHashMismatch { .. })),
            "expected ChunkHashMismatch, got: {err:?}"
        );

        // The target file must NOT exist (no partial write — Rule 6).
        assert!(
            !target.path().join("important.bin").exists(),
            "partial file must not exist after failed assembly"
        );

        // Tmp files must also be gone (Rule 6).
        let tmp_files: Vec<_> = std::fs::read_dir(target.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".librevault_tmp_")
            })
            .collect();
        assert!(
            tmp_files.is_empty(),
            "tmp file must be cleaned up: {tmp_files:?}"
        );
    }

    // ── write_conflict_copy ───────────────────────────────────────────────────

    #[tokio::test]
    async fn write_conflict_copy_copies_file_atomically() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());
        let (asm, _, _) = make_assembler(
            &target, db, rdb, store, ArchivePolicy::Trash { max_age_days: 0 },
        );

        let src = target.path().join("original.txt");
        let dst = target.path().join("original.conflicted.20260101T000000.host-aabbccdd.txt");
        let content = b"local winning version content";
        std::fs::write(&src, content).unwrap();

        asm.write_conflict_copy(&src, &dst).await.unwrap();

        // Conflict copy must have the same content.
        assert_eq!(std::fs::read(&dst).unwrap(), content, "conflict copy must be byte-for-byte identical");

        // Source must be untouched.
        assert_eq!(std::fs::read(&src).unwrap(), content, "source must not be modified");

        // No leftover tmp files.
        let leftover: Vec<_> = std::fs::read_dir(target.path()).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".librevault_tmp_"))
            .collect();
        assert!(leftover.is_empty(), "no tmp files must remain: {leftover:?}");
    }

    #[tokio::test]
    async fn write_conflict_copy_noop_when_source_absent() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());
        let (asm, _, _) = make_assembler(
            &target, db, rdb, store, ArchivePolicy::Trash { max_age_days: 0 },
        );

        let src = target.path().join("does_not_exist.txt");
        let dst = target.path().join("does_not_exist.conflicted.txt");

        // Must not error.
        asm.write_conflict_copy(&src, &dst).await.unwrap();

        // Destination must not be created.
        assert!(!dst.exists(), "conflict copy must not be created when source is absent");
    }

    #[tokio::test]
    async fn write_conflict_copy_creates_parent_dirs() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());
        let (asm, _, _) = make_assembler(
            &target, db, rdb, store, ArchivePolicy::Trash { max_age_days: 0 },
        );

        let src = target.path().join("file.txt");
        std::fs::write(&src, b"nested conflict test").unwrap();

        // Destination inside a sub-directory that does not yet exist.
        let dst = target.path().join("subdir").join("nested").join("file.conflicted.txt");

        asm.write_conflict_copy(&src, &dst).await.unwrap();

        assert!(dst.exists(), "conflict copy must be created even when parent dirs are missing");
        assert_eq!(std::fs::read(&dst).unwrap(), b"nested conflict test");
    }

    #[tokio::test]
    async fn assembler_creates_directory() {
        let db_dir = TempDir::new().unwrap();
        let target = TempDir::new().unwrap();
        let (db, rdb) = open_db(db_dir.path()).await;
        let store = Arc::new(InMemoryChunkStore::new());

        let (asm, _, _) = make_assembler(
            &target,
            db,
            rdb,
            store,
            ArchivePolicy::Trash { max_age_days: 0 },
        );

        let path_bytes = b"subdir/nested".to_vec();
        let object = ObjectMetadata {
            r#type: ObjectType::Directory as i32,
            path: path_bytes,
            ..Default::default()
        };

        asm.assemble(&object).await.unwrap();

        assert!(
            target.path().join("subdir").join("nested").is_dir(),
            "directory must be created"
        );
    }
}
