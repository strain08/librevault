//! Bucket — the root actor for one synchronized folder.
//!
//! A bucket owns:
//! - A [`DirectoryWatcherHandle`] that monitors the folder for changes.
//! - A [`BucketIndexerHandle`] that indexes files and builds snapshots.
//! - RocksDB-backed stores for snapshots, objects, datastreams, and chunks.
//! - A [`MaterializedFolder`] that tracks which chunks are available on disk.
//! - A [`PathIndex`] that tracks the last known mtime for each indexed path
//!   (used to skip re-indexing unchanged files — P4).
//!
//! External code interacts with a bucket through [`BucketHandle`].
//!
//! Each bucket opens its own isolated stores inside `<root>/.librevault/`:
//! - `index.rdb/` — RocksDB (snapshots, objects, datastreams)
//! - `state.db3` — SQLite (materialized chunk locations + path mtime index)

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::path::PointerPath;
use librevault_core::proto::object_metadata::ObjectType;
use librevault_core::proto::ReferenceHash;
use migration::{Migrator, MigratorTrait};
use rocksdb::{DBCompressionType, Options, DB};
use sea_orm::{ConnectOptions, Database};
use tokio::sync::mpsc;
use tracing::info;

use crate::archive::{ArchivePolicy, Archiver};
use crate::chunkstorage::materialized::MaterializedFolder;
use crate::indexer::preset::IndexerPreset;
use crate::datastream_storage::DataStreamStorage;
use crate::directory_watcher::{
    spawn_directory_watcher, DirectoryWatcherHandle, WatcherChange, WatcherChangeKind,
};
use crate::indexer::bucket::{spawn_bucket_indexer, BucketIndexerHandle};
use crate::indexer::pool::IndexerPool;
use crate::indexer::{IndexingEvent, IndexingTask, IndexingTaskKind, Policy};
use crate::object_storage::ObjectMetadataStorage;
use crate::path_index::PathIndex;
use crate::rdb::RocksDBObjectCRUD;
use crate::snapshot_storage::SnapshotStorage;

pub mod ignore;

const DEBOUNCE_MS: u64 = 500;
const TICK_MS: u64 = 100;

/// Per-folder configuration supplied when a bucket is registered.
///
/// All fields have `Default` implementations so callers only need to set what
/// differs from the standard behaviour.
#[derive(Clone, Debug, Default)]
pub struct BucketConfig {
    /// How previous file versions are preserved before overwriting.
    /// Defaults to [`ArchivePolicy::Trash`] with no expiry.
    pub archive_policy: ArchivePolicy,
    /// Indexer concurrency and I/O priority preset.
    /// Defaults to [`IndexerPreset::Responsivity`] — quiet background indexing.
    pub indexer_preset: IndexerPreset,
}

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
    archiver: Arc<Archiver>,
    snapstore: Arc<SnapshotStorage>,
    dss: Arc<DataStreamStorage>,
    objstore: Arc<ObjectMetadataStorage>,
    ms: Arc<MaterializedFolder>,
    path_index: Arc<PathIndex>,
    ignorer: ignore::Ignorer,
    indexer: BucketIndexerHandle,
    root: PathBuf,
    _watcher: DirectoryWatcherHandle,
    watcher_rx: mpsc::Receiver<WatcherChange>,
    /// Reference hash of the most recently produced snapshot.
    /// Used to set `Policy::SnapshotParent` on watcher-triggered tasks so that
    /// the lineage chain is maintained in the snapshot store.
    last_snapshot_ref: Option<ReferenceHash>,
}

/// Initialize all per-bucket stores and spawn the bucket task.
///
/// Opens isolated RocksDB and SQLite stores inside `<root>/.librevault/`,
/// runs any pending migrations, then wires up the watcher and indexer pipeline.
///
/// Returns a [`BucketHandle`] for sending commands.  The task runs until the
/// handle is dropped (channel closed).
pub async fn spawn_bucket(
    root: PathBuf,
    config: BucketConfig,
) -> BucketHandle {
    let pool = Arc::new(IndexerPool::new(config.indexer_preset));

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

    let archiver = Arc::new(Archiver::new(root.clone(), config.archive_policy));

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
    let path_index = Arc::new(PathIndex::new(rdb.clone()));
    let ignorer = ignore::Ignorer::new(&root);

    let (watcher_tx, watcher_rx) = mpsc::channel::<WatcherChange>(256);
    let watcher = spawn_directory_watcher(root.clone(), watcher_tx);

    let (event_tx, event_rx) = mpsc::channel::<IndexingEvent>(256);
    let indexer = spawn_bucket_indexer(pool, ms.clone(), dss.clone(), event_tx);

    let (cmd_tx, cmd_rx) = mpsc::channel::<BucketCmd>(64);

    let state = BucketState {
        archiver,
        snapstore,
        dss,
        objstore,
        ms,
        path_index,
        ignorer,
        indexer,
        root: root.clone(),
        _watcher: watcher,
        watcher_rx,
        last_snapshot_ref: None,
    };

    tokio::spawn(run_bucket(cmd_rx, event_rx, state));

    BucketHandle { cmd_tx }
}

async fn run_bucket(
    mut cmd_rx: mpsc::Receiver<BucketCmd>,
    mut event_rx: mpsc::Receiver<IndexingEvent>,
    mut state: BucketState,
) {
    // Debounce map: path → (time of last watcher event, what happened, is_dir).
    // Entries are flushed to the indexer once they've been stable for DEBOUNCE_MS.
    let mut pending: HashMap<PathBuf, (Instant, WatcherChangeKind, bool)> = HashMap::new();

    let mut debounce_tick =
        tokio::time::interval(Duration::from_millis(TICK_MS));
    debounce_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // ── External commands ──────────────────────────────────────────
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    BucketCmd::ReindexAll => {
                        let paths = state.ms.list_dirty_paths();
                        for path in paths {
                            if state.ignorer.is_ignored(&path, path.is_dir()) {
                                continue;
                            }
                            let _ = state.indexer.cmd_tx.send(IndexingTask {
                                kind: IndexingTaskKind::Index,
                                policy: Policy::Orphan,
                                root: state.root.clone(),
                                path,
                            }).await;
                        }
                    }
                }
            }

            // ── Indexer results ────────────────────────────────────────────
            event = event_rx.recv() => {
                let Some(event) = event else { break };
                match event {
                    IndexingEvent::SnapshotCreated { snapshot, objects, datastreams, chunks } => {
                        let new_ref = snapshot.reference().1;
                        info!(
                            "Snapshot created: {:?}, {} object(s), type={:?}",
                            new_ref,
                            objects.len(),
                            snapshot.r#type,
                        );

                        state.snapstore.put_entity(&snapshot);
                        for object in &objects {
                            state.objstore.put_entity(object);

                            // Update path index: deletions remove the entry,
                            // all other types record the new mtime.
                            let mtime_ns = object.filetimes
                                .as_ref()
                                .map(|ft| ft.mtime)
                                .unwrap_or(0);
                            if object.r#type == ObjectType::Deleted as i32 {
                                state.path_index.remove(&object.path).await;
                            } else {
                                state.path_index.upsert(&object.path, mtime_ns).await;
                            }
                        }
                        for ds in &datastreams {
                            state.dss.put_entity(ds);
                        }
                        for chunk in &chunks {
                            state.dss.put_entity(chunk);
                        }

                        state.last_snapshot_ref = Some(new_ref);
                    }
                }
            }

            // ── Filesystem change events (raw, pre-debounce) ───────────────
            change = state.watcher_rx.recv() => {
                let Some(change) = change else { break };

                // If .librevaultignore changed, reload the ignorer.
                if let Ok(rel) = change.path.strip_prefix(&state.root) {
                    if rel == PathBuf::from(".librevaultignore") {
                        info!("Reloading .librevaultignore for {:?}", state.root);
                        state.ignorer = ignore::Ignorer::new(&state.root);
                    }
                }

                // Insert or refresh the debounce entry.  If a delete arrives
                // after a modify (or vice-versa) the last event wins — the
                // flush will act on the most recent intent.
                pending.insert(change.path, (Instant::now(), change.kind, change.is_dir));
            }

            // ── Debounce timer ─────────────────────────────────────────────
            _ = debounce_tick.tick() => {
                let debounce = Duration::from_millis(DEBOUNCE_MS);
                let now = Instant::now();

                // Collect all entries that have been quiet for >= DEBOUNCE_MS.
                let ready: Vec<(PathBuf, WatcherChangeKind, bool)> = pending
                    .iter()
                    .filter(|(_, (t, _, _))| now.duration_since(*t) >= debounce)
                    .map(|(p, (_, k, d))| (p.clone(), *k, *d))
                    .collect();

                for (path, kind, is_dir) in ready {
                    pending.remove(&path);
                    process_ready_change(&path, kind, is_dir, &mut state).await;
                }
            }
        }
    }
}

/// Act on a debounced filesystem change: mtime-check, then submit to the indexer.
async fn process_ready_change(path: &PathBuf, kind: WatcherChangeKind, is_dir: bool, state: &mut BucketState) {
    if state.ignorer.is_ignored(path, is_dir) {
        return;
    }

    let policy = match &state.last_snapshot_ref {
        Some(r) => Policy::SnapshotParent(r.clone()),
        None => Policy::Orphan,
    };

    match kind {
        WatcherChangeKind::Modified => {
            // Only regular files produce chunks; skip directories.
            if !path.is_file() {
                return;
            }

            // P4 — mtime check: skip if the file hasn't changed since the last snapshot.
            if mtime_unchanged(path, &state.root, &state.path_index).await {
                return;
            }

            let _ = state.indexer.cmd_tx.send(IndexingTask {
                kind: IndexingTaskKind::Index,
                policy,
                root: state.root.clone(),
                path: path.clone(),
            }).await;
        }

        WatcherChangeKind::Deleted => {
            // Only emit a deletion record if the path was previously indexed.
            // (Avoids noisy records for temp files that were never indexed.)
            let Ok(pp) = PointerPath::from_path(path, &state.root, true) else { return };
            let known = state.path_index.get_mtime(&pp.into_vec()).await.is_some();
            if !known {
                return;
            }

            let _ = state.indexer.cmd_tx.send(IndexingTask {
                kind: IndexingTaskKind::Delete,
                policy,
                root: state.root.clone(),
                path: path.clone(),
            }).await;
        }
    }
}

/// Return `true` if the file's current mtime matches what we stored in the
/// path index after the last successful snapshot — meaning the file is
/// unchanged and can be skipped.
async fn mtime_unchanged(path: &PathBuf, root: &PathBuf, path_index: &PathIndex) -> bool {
    let current_mtime = match fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
    {
        Some(d) => d.as_nanos() as i64,
        None => return false,
    };

    let Ok(pp) = PointerPath::from_path(path, root, true) else {
        return false;
    };

    match path_index.get_mtime(&pp.into_vec()).await {
        Some(stored) => stored == current_mtime,
        None => false,
    }
}
