//! Bucket — the root actor for one synchronized folder.
//!
//! A bucket owns:
//! - A [`DirectoryWatcherHandle`] that monitors the folder for changes.
//! - A [`BucketIndexerHandle`] that indexes files and builds snapshots.
//! - RocksDB-backed stores for snapshots, objects, datastreams, and chunks.
//! - A [`MaterializedFolder`] that tracks which chunks are available on disk.
//!
//! External code interacts with a bucket through [`BucketHandle`].
//!
//! Each bucket opens its own isolated stores inside `<root>/.librevault/`:
//! - `index.rdb/` — RocksDB (snapshots, objects, datastreams)
//! - `state.db3` — SQLite (materialized chunk locations)

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use librevault_core::indexer::reference::ReferenceMaker;
use migration::{Migrator, MigratorTrait};
use prost::Message;
use rocksdb::{DBCompressionType, Options, DB};
use sea_orm::{ConnectOptions, Database};
use tokio::sync::mpsc;
use tracing::info;

use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;
use crate::directory_watcher::{spawn_directory_watcher, DirectoryWatcherHandle};
use crate::indexer::bucket::{spawn_bucket_indexer, BucketIndexerHandle};
use crate::indexer::pool::IndexerPool;
use crate::indexer::{IndexingEvent, IndexingTask, Policy};
use crate::object_storage::ObjectMetadataStorage;
use crate::rdb::RocksDBObjectCRUD;
use crate::snapshot_storage::SnapshotStorage;

/// Commands that can be sent to a bucket task.
pub enum BucketCmd {
    /// Walk every file in the bucket root and submit an [`IndexingTask`] for each.
    ReindexAll,
}

/// Public handle to a running bucket task.
pub struct BucketHandle {
    pub cmd_tx: mpsc::Sender<BucketCmd>,
}

impl BucketHandle {
    /// Trigger a full re-index of the bucket root directory.
    pub async fn reindex_all(&self) {
        let _ = self.cmd_tx.send(BucketCmd::ReindexAll).await;
    }
}

struct BucketState {
    snapstore: Arc<SnapshotStorage>,
    dss: Arc<DataStreamStorage>,
    objstore: Arc<ObjectMetadataStorage>,
    ms: Arc<MaterializedFolder>,
    indexer: BucketIndexerHandle,
    root: PathBuf,
    _watcher: DirectoryWatcherHandle,
}

/// Initialize all per-bucket stores and spawn the bucket task.
///
/// Opens isolated RocksDB and SQLite stores inside `<root>/.librevault/`,
/// runs any pending migrations, then wires up the watcher and indexer pipeline.
///
/// Returns a [`BucketHandle`] for sending commands.  The task runs until the
/// handle is dropped (channel closed).
pub async fn spawn_bucket(root: PathBuf, pool: Arc<IndexerPool>) -> BucketHandle {
    let meta_dir = root.join(".librevault");
    fs::create_dir_all(&meta_dir).unwrap();

    let db = {
        let mut opts = Options::default();
        opts.set_compression_type(DBCompressionType::Zstd);
        opts.create_if_missing(true);
        Arc::new(DB::open(&opts, meta_dir.join("index.rdb")).unwrap())
    };

    let rdb = {
        let sqlite_path = meta_dir.join("state.db3");
        // Ensure the file exists before connecting.
        let _ = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&sqlite_path);
        let url = format!("sqlite:{}", sqlite_path.to_str().unwrap());
        let mut conn_opts = ConnectOptions::new(url);
        conn_opts.sqlx_logging(false);
        let db = Database::connect(conn_opts).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        Arc::new(db)
    };

    let objstore = Arc::new(ObjectMetadataStorage::new(db.clone()));
    let snapstore = Arc::new(SnapshotStorage::new(db.clone()));
    let dss = Arc::new(DataStreamStorage::new(db.clone()));
    let ms = Arc::new(MaterializedFolder::new(
        &root,
        db.clone(),
        rdb.clone(),
        dss.clone(),
        objstore.clone(),
    ));

    let watcher = spawn_directory_watcher(root.clone());

    let (event_tx, event_rx) = mpsc::channel::<IndexingEvent>(256);
    let indexer = spawn_bucket_indexer(pool, ms.clone(), dss.clone(), event_tx);

    let (cmd_tx, cmd_rx) = mpsc::channel::<BucketCmd>(64);

    let state = BucketState {
        snapstore,
        dss,
        objstore,
        ms,
        indexer,
        root: root.clone(),
        _watcher: watcher,
    };

    tokio::spawn(run_bucket(cmd_rx, event_rx, state));

    BucketHandle { cmd_tx }
}

async fn run_bucket(
    mut cmd_rx: mpsc::Receiver<BucketCmd>,
    mut event_rx: mpsc::Receiver<IndexingEvent>,
    state: BucketState,
) {
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    BucketCmd::ReindexAll => {
                        let paths = state.ms.list_dirty_paths();
                        for path in paths {
                            let _ = state.indexer.cmd_tx.send(IndexingTask {
                                policy: Policy::Orphan,
                                root: state.root.clone(),
                                path,
                            }).await;
                        }
                    }
                }
            }

            event = event_rx.recv() => {
                let Some(event) = event else { break };
                match event {
                    IndexingEvent::SnapshotCreated { snapshot, objects, datastreams, chunks } => {
                        let refh = snapshot.reference().1;
                        info!(
                            "Snapshot created: {:?}, len: {}",
                            refh,
                            snapshot.encoded_len()
                        );
                        state.snapstore.put_entity(&snapshot);
                        for object in &objects {
                            state.objstore.put_entity(object);
                        }
                        for ds in &datastreams {
                            state.dss.put_entity(ds);
                        }
                        for chunk in &chunks {
                            state.dss.put_entity(chunk);
                        }
                    }
                }
            }
        }
    }
}
