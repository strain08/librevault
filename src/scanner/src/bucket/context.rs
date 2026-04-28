use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::archive::Archiver;
use crate::assembler::Assembler;
use crate::bucket_state_store::BucketStateStore;
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::materialized::MaterializedFolder;
use crate::conflict::ConflictDetector;
use crate::datastream_storage::DataStreamStorage;
use crate::directory_watcher::{DirectoryWatcherHandle, WatcherChange};
use crate::downloader::DownloaderHandle;
use crate::indexer::bucket::BucketIndexerHandle;
use crate::object_storage::ObjectMetadataStorage;
use crate::p2p::P2PCmd;
use crate::path_index::PathIndex;
use crate::signed_meta_storage::SignedMetaStorage;
use crate::snapshot_storage::SnapshotStorage;

use super::BucketCmd;

/// Immutable resources shared across the bucket actor.
///
/// Contains Arc handles to stores, actors, and configuration that do not
/// change during the lifetime of the bucket.
pub(crate) struct BucketContext {
    pub root: PathBuf,
    #[allow(dead_code)]
    pub archiver: Arc<Archiver>,
    pub snapstore: Arc<SnapshotStorage>,
    pub dss: Arc<DataStreamStorage>,
    pub objstore: Arc<ObjectMetadataStorage>,
    pub ms: Arc<MaterializedFolder>,
    pub path_index: Arc<PathIndex>,
    pub bucket_state_store: Arc<BucketStateStore>,
    pub indexer: BucketIndexerHandle,
    pub assembler: Arc<Assembler>,
    pub detector: ConflictDetector,
    pub _watcher: DirectoryWatcherHandle,
    pub watcher_rx: mpsc::Receiver<WatcherChange>,
    pub downloader: Option<DownloaderHandle>,
    pub secret: Option<librevault_core::secret::Secret>,
    pub folder_id: Option<Vec<u8>>,
    pub p2p_cmd_tx: Option<mpsc::Sender<P2PCmd>>,
    pub meta_store: Option<Arc<SignedMetaStorage>>,
    pub enc_storage: Option<Arc<EncStorage>>,
    pub cmd_tx: mpsc::Sender<BucketCmd>,
}
