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
use crate::downloader::DownloaderCmd;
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
    pub(super) root: PathBuf,
    #[allow(dead_code)]
    pub(super) archiver: Arc<Archiver>,
    pub(super) snapstore: Arc<SnapshotStorage>,
    pub(super) dss: Arc<DataStreamStorage>,
    pub(super) objstore: Arc<ObjectMetadataStorage>,
    pub(super) ms: Arc<MaterializedFolder>,
    pub(super) path_index: Arc<PathIndex>,
    pub(super) bucket_state_store: Arc<BucketStateStore>,
    pub(super) indexer: BucketIndexerHandle,
    pub(super) assembler: Arc<Assembler>,
    pub(super) detector: ConflictDetector,
    pub(super) _watcher: DirectoryWatcherHandle,
    pub(super) watcher_rx: mpsc::Receiver<WatcherChange>,
    /// Channel to the downloader task; owned by `FolderEngine` (Step 6).
    pub(super) downloader_tx: Option<mpsc::Sender<DownloaderCmd>>,
    pub(super) secret: Option<librevault_core::secret::Secret>,
    pub(super) folder_id: Option<Vec<u8>>,
    pub(super) p2p_cmd_tx: Option<mpsc::Sender<P2PCmd>>,
    pub(super) meta_store: Option<Arc<SignedMetaStorage>>,
    pub(super) enc_storage: Option<Arc<EncStorage>>,
    pub(super) cmd_tx: mpsc::Sender<BucketCmd>,
}
