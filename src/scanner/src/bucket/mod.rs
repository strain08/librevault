use std::path::PathBuf;
use std::sync::Arc;

use librevault_core::indexer::reference::ReferenceMaker;
use prost::Message;
use rocksdb::DB;
use sea_orm::DatabaseConnection;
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

pub enum BucketCmd {
    ReindexAll,
}

pub struct BucketHandle {
    pub cmd_tx: mpsc::Sender<BucketCmd>,
}

impl BucketHandle {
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

pub async fn spawn_bucket(
    db: Arc<DB>,
    rdb: Arc<DatabaseConnection>,
    root: PathBuf,
    pool: Arc<IndexerPool>,
) -> BucketHandle {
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
