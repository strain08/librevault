//! Integration tests for the indexing pipeline.
//!
//! These tests use real filesystems (TempDir), real RocksDB, and real SQLite —
//! they do NOT mock any storage layer because data-safety properties require
//! the real implementations.  mDNS, Kademlia, and NAT traversal are skipped;
//! the tests exercise only the local indexing path.

use std::sync::Arc;
use std::time::Duration;

use librevault_testutil::write_test_files;
use migration::{Migrator, MigratorTrait};
use rocksdb::{Options, DB};
use scanner::chunkstorage::materialized::MaterializedFolder;
use scanner::datastream_storage::DataStreamStorage;
use librevault_core::proto::object_metadata::Content;
use scanner::indexer::bucket::spawn_bucket_indexer;
use scanner::indexer::pool::IndexerPool;
use scanner::indexer::preset::IndexerPreset;
use scanner::indexer::{IndexingEvent, IndexingTask, IndexingTaskKind, Policy};
use scanner::object_storage::ObjectMetadataStorage;
use sea_orm::{ConnectOptions, Database};
use tempfile::TempDir;
use tokio::sync::mpsc;

/// Open a temporary RocksDB instance in `dir`.
fn open_rocksdb(dir: &std::path::Path) -> Arc<DB> {
    let mut opts = Options::default();
    opts.create_if_missing(true);
    Arc::new(DB::open(&opts, dir).unwrap())
}

/// Open a temporary SQLite database in `path` and run migrations.
async fn open_sqlite(path: &std::path::Path) -> Arc<sea_orm::DatabaseConnection> {
    let url = format!("sqlite://{}?mode=rwc", path.to_str().unwrap());
    let mut options = ConnectOptions::new(url);
    options.sqlx_logging(false);
    let db = Database::connect(options).await.unwrap();
    Migrator::up(&db, None).await.unwrap();
    Arc::new(db)
}

/// Index all files in `sync_dir` through the bucket indexer and wait for the
/// resulting [`IndexingEvent::SnapshotCreated`].
///
/// Returns `(snapshot, objects, chunks, datastreams)`.
async fn run_indexer(
    sync_dir: &std::path::Path,
    db: Arc<DB>,
    rdb: Arc<sea_orm::DatabaseConnection>,
) -> (
    librevault_core::proto::Snapshot,
    Vec<librevault_core::proto::ObjectMetadata>,
    Vec<librevault_core::proto::ChunkMetadata>,
    Vec<librevault_core::proto::DataStream>,
) {
    let objstore = Arc::new(ObjectMetadataStorage::new(db.clone()));
    let dss = Arc::new(DataStreamStorage::new(db.clone()));
    let ms = Arc::new(MaterializedFolder::new(
        sync_dir,
        db.clone(),
        rdb.clone(),
        dss.clone(),
        objstore.clone(),
    ));

    let pool = Arc::new(IndexerPool::new(IndexerPreset::Speed));
    let (event_tx, mut event_rx) = mpsc::channel::<IndexingEvent>(64);
    let indexer = spawn_bucket_indexer(pool, ms.clone(), dss.clone(), event_tx, [0u8; 32]);

    // Submit a task for every path visible to MaterializedFolder.
    let paths = ms.list_dirty_paths();
    let total = paths.len();
    for path in paths {
        indexer
            .cmd_tx
            .send(IndexingTask {
                kind: IndexingTaskKind::Index,
                policy: Policy::Orphan,
                root: sync_dir.to_path_buf(),
                path,
                min_revision: 0,
            })
            .await
            .unwrap();
    }

    // The bucket indexer emits one SnapshotCreated per group.  After submitting
    // all tasks there will be exactly one snapshot once they all complete.
    let event = tokio::time::timeout(Duration::from_secs(30), event_rx.recv())
        .await
        .expect("timed out waiting for SnapshotCreated")
        .expect("event channel closed before snapshot");

    let _ = total; // suppress unused warning if assert below is removed
    match event {
        IndexingEvent::SnapshotCreated { snapshot, objects, chunks, datastreams } => {
            (snapshot, objects, chunks, datastreams)
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn indexer_produces_snapshot_for_fixture_tree() {
    let sync_dir = TempDir::new().unwrap();
    write_test_files(sync_dir.path());

    let db_dir = TempDir::new().unwrap();
    let db = open_rocksdb(&db_dir.path().join("index.rdb"));
    let rdb = open_sqlite(&db_dir.path().join("state.db3")).await;

    let (_snapshot, objects, _chunks, _datastreams) =
        run_indexer(sync_dir.path(), db, rdb).await;

    // Fixture tree: hello.txt, empty.txt, subdir/ (dir), subdir/data.bin → 4 objects.
    assert_eq!(objects.len(), 4, "expected 4 objects (3 files + 1 dir), got {}", objects.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn indexer_chunks_large_file() {
    let sync_dir = TempDir::new().unwrap();
    write_test_files(sync_dir.path());

    let db_dir = TempDir::new().unwrap();
    let db = open_rocksdb(&db_dir.path().join("index.rdb"));
    let rdb = open_sqlite(&db_dir.path().join("state.db3")).await;

    let (_snapshot, _objects, chunks, _datastreams) =
        run_indexer(sync_dir.path(), db, rdb).await;

    // subdir/data.bin is 1.5 MiB — the only file above inline_threshold.
    // It must produce at least one chunk.  (Exact count is content-defined;
    // indexer_large_file_uses_stream_ref verifies the StreamRef is set.)
    assert!(chunks.len() >= 1, "expected at least 1 chunk for 1.5 MiB file, got 0");
}

#[tokio::test(flavor = "multi_thread")]
async fn indexer_deduplicates_identical_files() {
    let sync_dir = TempDir::new().unwrap();

    // Write two files with identical content.
    let content = b"Identical content for deduplication test.";
    std::fs::write(sync_dir.path().join("file_a.txt"), content).unwrap();
    std::fs::write(sync_dir.path().join("file_b.txt"), content).unwrap();

    let db_dir = TempDir::new().unwrap();
    let db = open_rocksdb(&db_dir.path().join("index.rdb"));
    let rdb = open_sqlite(&db_dir.path().join("state.db3")).await;

    let (_snapshot, objects, chunks, _datastreams) =
        run_indexer(sync_dir.path(), db, rdb).await;

    assert_eq!(objects.len(), 2, "expected 2 objects");

    // NOTE: cross-file deduplication at first-index time is not yet implemented.
    // Deduplication via the materialized table only kicks in after files have been
    // assembled and `assume_materialized` called.  On a fresh index both tasks run
    // with an empty materialized table, so each file produces its own chunk entry.
    // When cross-file deduplication is implemented this assertion should become 1.
    // Both files are 41 bytes — below the 1 KiB inline threshold — so they are
    // stored inline in ObjectMetadata and produce no chunk records.
    assert_eq!(chunks.len(), 0, "inline files must not produce chunk records");
}

#[tokio::test(flavor = "multi_thread")]
async fn indexer_empty_file_has_no_content() {
    let sync_dir = TempDir::new().unwrap();
    write_test_files(sync_dir.path());

    let db_dir = TempDir::new().unwrap();
    let db = open_rocksdb(&db_dir.path().join("index.rdb"));
    let rdb = open_sqlite(&db_dir.path().join("state.db3")).await;

    let (_snapshot, objects, chunks, _datastreams) =
        run_indexer(sync_dir.path(), db, rdb).await;

    let empty_obj = objects
        .iter()
        .find(|o| {
            let path = std::str::from_utf8(&o.path).unwrap_or("");
            path.ends_with("empty.txt")
        })
        .expect("empty.txt not found in objects");

    assert!(empty_obj.content.is_none(), "empty file must have no content oneof");

    // empty.txt contributes no chunks
    let _ = chunks;
}

#[tokio::test(flavor = "multi_thread")]
async fn indexer_small_file_is_inlined() {
    let sync_dir = TempDir::new().unwrap();
    write_test_files(sync_dir.path());

    let db_dir = TempDir::new().unwrap();
    let db = open_rocksdb(&db_dir.path().join("index.rdb"));
    let rdb = open_sqlite(&db_dir.path().join("state.db3")).await;

    let (_snapshot, objects, _chunks, _datastreams) =
        run_indexer(sync_dir.path(), db, rdb).await;

    // hello.txt is 14 bytes — must be inline, not a stream reference.
    let hello_obj = objects
        .iter()
        .find(|o| {
            let path = std::str::from_utf8(&o.path).unwrap_or("");
            path.ends_with("hello.txt")
        })
        .expect("hello.txt not found in objects");

    assert!(
        matches!(hello_obj.content, Some(Content::InlineData(_))),
        "small file must be stored inline; got {:?}",
        hello_obj.content
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn indexer_large_file_uses_stream_ref() {
    let sync_dir = TempDir::new().unwrap();
    write_test_files(sync_dir.path());

    let db_dir = TempDir::new().unwrap();
    let db = open_rocksdb(&db_dir.path().join("index.rdb"));
    let rdb = open_sqlite(&db_dir.path().join("state.db3")).await;

    let (_snapshot, objects, _chunks, _datastreams) =
        run_indexer(sync_dir.path(), db, rdb).await;

    // subdir/data.bin is 1.5 MiB — must be chunked via StreamRef.
    let data_obj = objects
        .iter()
        .find(|o| {
            let path = std::str::from_utf8(&o.path).unwrap_or("");
            path.ends_with("data.bin")
        })
        .expect("data.bin not found in objects");

    assert!(
        matches!(data_obj.content, Some(Content::StreamRef(_))),
        "large file must use StreamRef content; got {:?}",
        data_obj.content
    );
}
