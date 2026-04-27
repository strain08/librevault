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
//! - `state.db3` — SQLite (materialized chunk locations, path mtime index, bucket state)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::path::PointerPath;
use librevault_core::proto::{ObjectMetadata, ReferenceHash, Snapshot};
use librevault_core::proto::snapshot::Type as SnapshotType;
use prost::Message as _;
use migration::{Migrator, MigratorTrait};
use rocksdb::{DBCompressionType, Options, DB};
use sea_orm::{ConnectOptions, Database};
use tokio::sync::mpsc;
use tracing::info;
use hex;

use crate::archive::{ArchivePolicy, Archiver};
use crate::assembler::Assembler;
use crate::chunkstorage::chain::ChainStorage;
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::materialized::MaterializedFolder;
use crate::chunkstorage::memory::{DEFAULT_MAX_BYTES, MemoryStorage};
use crate::chunkstorage::open::OpenStorage;
use crate::chunkstorage::ChunkProvider;
use crate::conflict::{ConflictDetector, ConflictOutcome, Resolver, conflict_copy_path};
use crate::downloader::{DownloaderCmd, DownloaderHandle, spawn_downloader};
use crate::p2p::P2PCmd;
use crate::indexer::preset::IndexerPreset;
use crate::datastream_storage::DataStreamStorage;
use crate::signed_meta_storage::{SignedMetaStorage, path_id_of, revision_of};
use crate::directory_watcher::{
    spawn_directory_watcher, DirectoryWatcherHandle, WatcherChange, WatcherChangeKind,
};
use crate::indexer::bucket::{spawn_bucket_indexer, BucketIndexerHandle};
use crate::indexer::pool::IndexerPool;
use crate::indexer::{IndexingEvent, IndexingTask, IndexingTaskKind, Policy};
use crate::object_storage::ObjectMetadataStorage;
use crate::bucket_state_store::BucketStateStore;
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
    /// Apply a remote `ObjectMetadata` to the local filesystem, performing
    /// conflict detection and resolution first (§2.6).
    ///
    /// `all_peers_lwt_capable` — pass `true` when all authenticated peers
    /// advertise both `CAP_TIME_TRUSTED` and `CAP_MTIME_PRECISE`.
    ApplyRemoteMeta {
        meta: ObjectMetadata,
        all_peers_lwt_capable: bool,
        /// Human-readable label of the remote node that sent this metadata.
        remote_device_name: String,
        /// First 7 hex chars of the remote peer's libp2p `PeerId`.
        remote_short_peer_id: String,
    },
    /// Triggered by the Downloader when all chunks for a file have been fetched
    /// and decrypted into `MemoryStorage` — assembles the file now (§2.7).
    AssembleNow { meta: ObjectMetadata },
}

/// A remote `ApplyRemoteMeta` that was deferred because a local edit is in
/// flight but not yet snapshotted.  Re-queued when `SnapshotCreated` fires
/// for the same path.
struct DeferredMeta {
    meta: ObjectMetadata,
    all_peers_lwt_capable: bool,
    remote_device_name: String,
    remote_short_peer_id: String,
}

/// Outcome returned by [`apply_remote_meta`].
enum ApplyOutcome {
    /// Nothing notable happened.
    Nothing,
    /// A remote deletion was assembled — caller must suppress the watcher echo.
    DeletionApplied(ObjectMetadata),
    /// A pending local edit was detected; the caller should defer and retry
    /// once the indexer emits `SnapshotCreated` for this path.
    Deferred,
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

    /// Apply a remote `ObjectMetadata` after conflict detection (§2.6).
    ///
    /// `all_peers_lwt_capable` — true when all authenticated peers for the
    /// folder advertise `CAP_TIME_TRUSTED + CAP_MTIME_PRECISE`.
    pub async fn apply_remote_meta(
        &self,
        meta: ObjectMetadata,
        all_peers_lwt_capable: bool,
        remote_device_name: String,
        remote_short_peer_id: String,
    ) {
        let _ = self.cmd_tx.send(BucketCmd::ApplyRemoteMeta {
            meta,
            all_peers_lwt_capable,
            remote_device_name,
            remote_short_peer_id,
        }).await;
    }
}

struct BucketState {
    #[allow(dead_code)]
    archiver: Arc<Archiver>,
    snapstore: Arc<SnapshotStorage>,
    dss: Arc<DataStreamStorage>,
    objstore: Arc<ObjectMetadataStorage>,
    ms: Arc<MaterializedFolder>,
    path_index: Arc<PathIndex>,
    bucket_state_store: Arc<BucketStateStore>,
    ignorer: ignore::Ignorer,
    indexer: BucketIndexerHandle,
    assembler: Arc<Assembler>,
    detector: ConflictDetector,
    root: PathBuf,
    _watcher: DirectoryWatcherHandle,
    watcher_rx: mpsc::Receiver<WatcherChange>,
    /// Reference hash of the most recently produced snapshot.
    last_snapshot_ref: Option<ReferenceHash>,
    /// Downloader task for this folder (§2.7).
    downloader: Option<DownloaderHandle>,
    /// The folder's secret for chunk decryption (§2.7).
    secret: Option<librevault_core::secret::Secret>,
    /// The folder identifier (§2.7).
    folder_id: Option<Vec<u8>>,
    /// P2P command channel for publishing HaveMeta/HaveChunk announcements.
    p2p_cmd_tx: Option<mpsc::Sender<P2PCmd>>,
    /// SignedMeta storage — used to sign and persist ObjectMetadata, and to
    /// serve MetaRequest replies via the shared Arc passed to the P2P layer.
    meta_store: Option<Arc<SignedMetaStorage>>,
    enc_storage: Option<Arc<EncStorage>>,
    /// Command sender for this bucket — used to re-queue deferred remote metas.
    cmd_tx: mpsc::Sender<BucketCmd>,
    /// Remote metas deferred because a local edit was in-flight at detection time.
    deferred_remote_metas: Vec<DeferredMeta>,
    /// PointerPath bytes of paths whose next watcher `Deleted` event should be
    /// suppressed because the deletion was performed by remote assembly, not by
    /// the local user.  Prevents B from creating a local deletion snapshot with
    /// a newer timestamp that would then conflict with A's subsequent resurrection.
    suppressed_deletions: HashSet<Vec<u8>>,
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
    p2p_cmd_tx: Option<mpsc::Sender<P2PCmd>>,
    secret: Option<librevault_core::secret::Secret>,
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
    let bucket_state_store = Arc::new(BucketStateStore::new(rdb.clone()));
    let persisted_last_snapshot_ref = bucket_state_store.get_last_snapshot_ref().await;
    let ignorer = ignore::Ignorer::new(&root);

    let enc_key: [u8; 32] = secret
        .as_ref()
        .and_then(|s| s.get_symmetric_key().ok())
        .and_then(|k| k.try_into().ok())
        .unwrap_or([0u8; 32]);

    let open_storage = Arc::new(OpenStorage::new(ms.clone(), dss.clone()));
    let memory_storage = Arc::new(MemoryStorage::new(DEFAULT_MAX_BYTES));

    // EncStorage requires a symmetric key — available for Signer/Decrypter but not Verifier.
    let enc_storage: Option<Arc<EncStorage>> = secret
        .as_ref()
        .filter(|s| s.get_symmetric_key().is_ok())
        .map(|s| Arc::new(EncStorage::new(db.clone(), s.clone())));

    let mut chain_providers: Vec<Arc<dyn ChunkProvider>> = vec![
        Arc::clone(&memory_storage) as Arc<dyn ChunkProvider>,
    ];
    if let Some(enc) = &enc_storage {
        chain_providers.push(Arc::clone(enc) as Arc<dyn ChunkProvider>);
    }
    chain_providers.push(Arc::clone(&open_storage) as Arc<dyn ChunkProvider>);
    let chain_storage = Arc::new(ChainStorage::new(chain_providers));
    let assembler = Arc::new(Assembler::new(
        root.clone(),
        archiver.clone(),
        chain_storage,
        dss.clone(),
        ms.clone(),
        enc_key,
    ));
    let detector = ConflictDetector::new(snapstore.clone(), objstore.clone());

    let (watcher_tx, watcher_rx) = mpsc::channel::<WatcherChange>(256);
    let watcher = spawn_directory_watcher(root.clone(), watcher_tx);

    let (event_tx, event_rx) = mpsc::channel::<IndexingEvent>(256);
    let indexer = spawn_bucket_indexer(pool, ms.clone(), dss.clone(), event_tx, enc_key);

    let (cmd_tx, cmd_rx) = mpsc::channel::<BucketCmd>(64);

    // Spawn the Downloader if P2P and a folder secret are available (§2.7).
    let folder_id = secret.as_ref().map(|s| s.get_id());

    // Create the SignedMetaStorage backed by the same RocksDB instance.
    let meta_store: Option<Arc<SignedMetaStorage>> = folder_id.as_ref().map(|_| {
        Arc::new(SignedMetaStorage::new(db.clone()))
    });

    let downloader = match (p2p_cmd_tx.as_ref(), secret.as_ref(), folder_id.as_ref()) {
        (Some(p2p_tx), Some(sec), Some(fid)) => {
            let mut secrets = std::collections::HashMap::new();
            secrets.insert(fid.clone(), sec.clone());
            let dl = spawn_downloader(
                db.clone(),
                memory_storage.clone(),
                enc_storage.clone(),
                cmd_tx.clone(),
                p2p_tx.clone(),
                secrets,
            );
            // Register the downloader's channel and uploader stores with the P2P layer.
            let _ = p2p_tx.try_send(P2PCmd::RegisterDownloader {
                folder_id: fid.clone(),
                tx: dl.cmd_tx.clone(),
            });

            let uploader_store = Arc::new(ChainStorage::new(vec![
                enc_storage.clone().unwrap() as Arc<dyn ChunkProvider>,
                Arc::new(OpenStorage::new(ms.clone(), dss.clone())),
            ]));
            let _ = p2p_tx.try_send(P2PCmd::RegisterUploader {
                folder_id: fid.clone(),
                dss: dss.clone(),
                chunk_store: uploader_store,
                enc_storage: enc_storage.clone(),
            });
            // Register the bucket cmd channel for MetaReply forwarding.
            let _ = p2p_tx.try_send(P2PCmd::RegisterBucket {
                folder_id: fid.clone(),
                tx: cmd_tx.clone(),
            });
            // Register the SignedMetaStorage so the P2P layer can serve MetaRequests.
            if let Some(ms_arc) = &meta_store {
                let _ = p2p_tx.try_send(P2PCmd::RegisterMetaStore {
                    folder_id: fid.clone(),
                    store: Arc::clone(ms_arc),
                });
            }
            Some(dl)
        }
        _ => None,
    };

    let state = BucketState {
        archiver,
        snapstore,
        dss,
        objstore,
        ms,
        path_index,
        bucket_state_store,
        ignorer,
        indexer,
        assembler,
        detector,
        root: root.clone(),
        _watcher: watcher,
        watcher_rx,
        last_snapshot_ref: persisted_last_snapshot_ref,
        downloader,
        secret,
        folder_id,
        p2p_cmd_tx,
        meta_store,
        enc_storage,
        cmd_tx: cmd_tx.clone(),
        deferred_remote_metas: Vec::new(),
        suppressed_deletions: HashSet::new(),
    };

    tokio::spawn(run_bucket(cmd_rx, event_rx, state));

    let handle = BucketHandle { cmd_tx };
    handle.reindex_all().await;
    handle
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
                        info!(
                            "[bucket] ReindexAll: {} paths found, last_snapshot_ref={}",
                            paths.len(),
                            state.last_snapshot_ref.as_ref().map(|r| hex::encode(&r.multihash[..4])).unwrap_or_else(|| "None".into()),
                        );
                        for path in paths {
                            if state.ignorer.is_ignored(&path, path.is_dir()) {
                                continue;
                            }
                            let _ = state.indexer.cmd_tx.send(IndexingTask {
                                kind: IndexingTaskKind::Index,
                                policy: Policy::Orphan,
                                root: state.root.clone(),
                                path,
                                min_revision: 0,
                            }).await;
                        }
                    }
                    BucketCmd::ApplyRemoteMeta {
                        meta,
                        all_peers_lwt_capable,
                        remote_device_name,
                        remote_short_peer_id,
                    } => {
                        let outcome = apply_remote_meta(
                            &state,
                            meta.clone(),
                            all_peers_lwt_capable,
                            &remote_device_name,
                            &remote_short_peer_id,
                        ).await;
                        match outcome {
                            ApplyOutcome::Deferred => {
                                tracing::info!(
                                    "[bucket] ApplyRemoteMeta deferred (pending local edit) path={}",
                                    hex::encode(&meta.path),
                                );
                                state.deferred_remote_metas.push(DeferredMeta {
                                    meta,
                                    all_peers_lwt_capable,
                                    remote_device_name,
                                    remote_short_peer_id,
                                });
                            }
                            ApplyOutcome::Nothing => {}
                            ApplyOutcome::DeletionApplied(del_meta) => {
                            let path_bytes = del_meta.path.clone();
                            let del_mtime = del_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
                            state.suppressed_deletions.insert(path_bytes.clone());
                            state.path_index.upsert(&path_bytes, del_mtime).await;

                            // Record the remote deletion in our local snapshot chain.
                            // Without this, last_snapshot_ref stays pointing at the
                            // pre-deletion file snapshot, so a same-content resurrection
                            // from a peer is incorrectly classified as Identical and dropped.
                            let obj_ref = state.objstore.put_entity(&del_meta);
                            let del_snap = Snapshot {
                                parents: state.last_snapshot_ref.iter().cloned().collect(),
                                r#type: SnapshotType::Delta as i32,
                                object_md: vec![obj_ref],
                                datastream: vec![],
                            };
                            let snap_ref = state.snapstore.put_entity(&del_snap);
                            info!(
                                "[bucket] recorded remote deletion in snapshot chain → {}",
                                hex::encode(&snap_ref.multihash[..4]),
                            );
                            state.last_snapshot_ref = Some(snap_ref);
                            state.bucket_state_store.set_last_snapshot_ref(state.last_snapshot_ref.as_ref()).await;

                            // GC: prune orphaned EncStorage chunks from the deleted file.
                            if let Some(enc) = &state.enc_storage {
                                let deleted = crate::gc::collect_enc_chunks(
                                    &state.snapstore,
                                    &state.objstore,
                                    &state.dss,
                                    enc,
                                    state.last_snapshot_ref.as_ref(),
                                ).await;
                                if deleted > 0 {
                                    info!("[bucket] GC removed {deleted} orphaned enc chunks");
                                }
                            }

                            // Clear any already-queued pending debounce entry for this path.
                            if let Ok(abs) = PointerPath::from(path_bytes).as_path(Some(&state.root)) {
                                pending.remove(&abs);
                            }
                        }
                        } // match outcome
                    }
                    BucketCmd::AssembleNow { meta } => {
                        if let Err(e) = state.assembler.assemble(&meta).await {
                            tracing::warn!("AssembleNow failed: {e}");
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
                            info!(
                                "[bucket] Snapshot includes object: path={:?} type={:?} mtime={}",
                                hex::encode(&object.path),
                                object.r#type,
                                object.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
                            );
                            state.objstore.put_entity(object);

                            // Update path index: deletions remove the entry,
                            // all other types record the new mtime.
                            let mtime_ns = object.filetimes
                                .as_ref()
                                .map(|ft| ft.mtime)
                                .unwrap_or(0);
                            // Always upsert — deletions set a revision watermark so
                            // re-created files get min_revision > T_del, preventing
                            // B from falsely matching the pre-deletion revision.
                            state.path_index.upsert(&object.path, mtime_ns).await;
                        }
                        for ds in &datastreams {
                            state.dss.put_entity(ds);
                        }
                        for chunk in &chunks {
                            state.dss.put_chunk_md(chunk);
                        }

                        // Populate the MaterializedFolder SQLite index so OpenStorage
                        // can serve these chunks to peers via BlockRequest (§2.8).
                        for object in &objects {
                            let (_, obj_refh) = object.reference();
                            state.ms.assume_materialized(&obj_refh).await;
                        }

                        // Sign each object and store it in the SignedMetaStorage, then
                        // announce it to peers via HaveMeta gossipsub.
                        if let (Some(sec), Some(fid), Some(p2p_tx)) = (
                            &state.secret, &state.folder_id, &state.p2p_cmd_tx
                        ) {
                            for object in &objects {
                                let meta_bytes = object.encode_to_vec();
                                if let Ok(signature) = sec.sign(&meta_bytes) {
                                    let signed_meta = librevault_core::proto::SignedMeta {
                                        meta: meta_bytes,
                                        signature,
                                    };
                                    if let Some(ms) = &state.meta_store {
                                        let pid = path_id_of(object);
                                        let rev = revision_of(object);
                                        ms.put(&pid, rev, &signed_meta);
                                        tracing::debug!(
                                            "[meta_store] stored: path_id={} revision={}",
                                            hex::encode(&pid),
                                            rev,
                                        );
                                    }
                                }
                                let path_revision = librevault_core::proto::PathRevision {
                                    path_id: path_id_of(object),
                                    revision: revision_of(object),
                                };
                                let _ = p2p_tx.try_send(P2PCmd::PublishHaveMeta {
                                    folder_id: fid.clone(),
                                    path_revision,
                                    bitfield: vec![],
                                });
                            }
                            // Announce each available chunk.
                            for chunk in &chunks {
                                if let Some(ct_refh) = &chunk.chunk {
                                    let _ = p2p_tx.try_send(P2PCmd::PublishHaveChunk {
                                        folder_id: fid.clone(),
                                        ct_hash: ct_refh.multihash.clone(),
                                    });
                                }
                            }
                        }

                        info!(
                            "[bucket] last_snapshot_ref updated → {}",
                            hex::encode(&new_ref.multihash[..4]),
                        );
                        state.last_snapshot_ref = Some(new_ref);
                        state.bucket_state_store.set_last_snapshot_ref(state.last_snapshot_ref.as_ref()).await;

                        // Re-queue any remote metas that were deferred because a local
                        // edit was in-flight for the same path.  Now that the indexer has
                        // emitted SnapshotCreated, path_index is up-to-date and detect()
                        // will correctly classify them as Conflict rather than NoConflict.
                        if !state.deferred_remote_metas.is_empty() {
                            let indexed_paths: HashSet<Vec<u8>> =
                                objects.iter().map(|o| o.path.clone()).collect();
                            let all_deferred: Vec<DeferredMeta> =
                                state.deferred_remote_metas.drain(..).collect();
                            let (to_requeue, to_keep): (Vec<DeferredMeta>, Vec<DeferredMeta>) =
                                all_deferred.into_iter().partition(|d| indexed_paths.contains(&d.meta.path));
                            state.deferred_remote_metas = to_keep;
                            for d in to_requeue {
                                info!(
                                    "[bucket] re-queuing deferred ApplyRemoteMeta for path={}",
                                    hex::encode(&d.meta.path),
                                );
                                let _ = state.cmd_tx.try_send(BucketCmd::ApplyRemoteMeta {
                                    meta: d.meta,
                                    all_peers_lwt_capable: d.all_peers_lwt_capable,
                                    remote_device_name: d.remote_device_name,
                                    remote_short_peer_id: d.remote_short_peer_id,
                                });
                            }
                        }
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

                info!("[bucket] Watcher event: {:?} {:?} (is_dir={})", change.kind, change.path, change.is_dir);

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
                    info!("[bucket] Debounce ready: {:?} {:?} (is_dir={})", kind, path, is_dir);
                    process_ready_change(&path, kind, is_dir, &mut state).await;
                }
            }
        }
    }
}

/// Act on a debounced filesystem change: mtime-check, then submit to the indexer.
async fn process_ready_change(path: &PathBuf, kind: WatcherChangeKind, is_dir: bool, state: &mut BucketState) {
    if state.ignorer.is_ignored(path, is_dir) {
        info!("[bucket] Ignoring change for {:?}", path);
        return;
    }

    let policy = match &state.last_snapshot_ref {
        Some(r) => Policy::SnapshotParent(r.clone()),
        None => Policy::Orphan,
    };

    match kind {
        WatcherChangeKind::Modified => {
            if path.is_dir() {
                // Index a directory only once (on first appearance) so it is tracked
                // in path_index and its future deletion can be propagated.  Subsequent
                // mtime bumps caused by files created inside are intentionally ignored.
                let Ok(pp) = PointerPath::from_path(path, &state.root, true) else {
                    info!("[bucket] PointerPath failed for dir {:?}", path);
                    return;
                };
                if state.path_index.get_mtime(&pp.into_vec()).await.is_none() {
                    info!("[bucket] Submitting directory for indexing: {:?}", path);
                    let _ = state.indexer.cmd_tx.send(IndexingTask {
                        kind: IndexingTaskKind::Index,
                        policy,
                        root: state.root.clone(),
                        path: path.clone(),
                        min_revision: 0,
                    }).await;
                } else {
                    info!("[bucket] Directory already indexed, skipping: {:?}", path);
                }
                return;
            }

            if !path.is_file() {
                info!("[bucket] Modified, but not a file/dir, skipping: {:?}", path);
                return;
            }

            // P4 — mtime check: skip if the file hasn't changed since the last snapshot.
            if mtime_unchanged(path, &state.root, &state.path_index).await {
                info!("[bucket] Mtime unchanged, skipping: {:?}", path);
                return;
            }

            let Ok(pp) = PointerPath::from_path(path, &state.root, true) else {
                info!("[bucket] PointerPath failed for file {:?}", path);
                return;
            };

            info!("[bucket] Submitting file for indexing: {:?}", path);
            let last_revision = state.path_index.get_mtime(&pp.into_vec()).await.unwrap_or(0);
            let _ = state.indexer.cmd_tx.send(IndexingTask {
                kind: IndexingTaskKind::Index,
                policy,
                root: state.root.clone(),
                path: path.clone(),
                min_revision: last_revision + 1,
            }).await;
        }

        WatcherChangeKind::Deleted => {
            // Only emit a deletion record if the path was previously indexed.
            // (Avoids noisy records for temp files that were never indexed.)
            let Ok(pp) = PointerPath::from_path(path, &state.root, true) else {
                info!("[bucket] PointerPath failed for deleted {:?}", path);
                return;
            };
            let path_bytes = pp.into_vec();

            // Suppress the echo of deletions performed by remote assembly.
            if state.suppressed_deletions.remove(&path_bytes) {
                info!("[bucket] Suppressed deletion echo for {:?}", path);
                return;
            }

            let last_revision = state.path_index.get_mtime(&path_bytes).await;
            if last_revision.is_none() {
                info!("[bucket] Deleted but not known, skipping: {:?}", path);
                return;
            }

            info!("[bucket] Submitting deletion for indexing: {:?}", path);
            let _ = state.indexer.cmd_tx.send(IndexingTask {
                kind: IndexingTaskKind::Delete,
                policy,
                root: state.root.clone(),
                path: path.clone(),
                min_revision: last_revision.unwrap() + 1,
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

/// Assemble `meta` directly if all its chunks are already available locally, or
/// send it to the Downloader if any chunks still need to be fetched (§2.7).
///
/// For non-chunked files (empty, inline, directory) assembly is always immediate.
async fn request_or_assemble(state: &BucketState, meta: ObjectMetadata) {
    use librevault_core::proto::object_metadata::Content;
    use crate::rdb::RocksDBObjectCRUD;

    // Ensure the ObjectMetadata is in objstore so assume_materialized can find it
    // after assembly.  For locally-indexed files this is done in SnapshotCreated;
    // for remote objects we must store it here before triggering assembly.
    state.objstore.put_entity(&meta);

    match &meta.content {
        Some(Content::StreamRef(stream_ref)) => {
            // Chunked file — resolve chunk metadata and decide where to route.
            if let Some(dl) = &state.downloader {
                let ds: librevault_core::proto::DataStream = match state.dss.get_entity(stream_ref) {
                    Some(d) => d,
                    None => {
                        // DataStream not yet in our store — assemble will fail, but
                        // try anyway (it will produce a clear error).
                        if let Err(e) = state.assembler.assemble(&meta).await {
                            tracing::warn!("request_or_assemble: assemble failed: {e}");
                        }
                        return;
                    }
                };
                let chunk_md_pairs: Vec<(Vec<u8>, librevault_core::proto::ChunkMetadata)> = ds
                    .chunk_md
                    .iter()
                    .filter_map(|refh| {
                        state.dss.get_chunk_md(refh).and_then(|cm| {
                            let ct_hash = cm.chunk.as_ref().map(|c| c.multihash.clone())?;
                            Some((ct_hash, cm))
                        })
                    })
                    .collect();

                if chunk_md_pairs.is_empty() {
                    // No chunks (empty stream?) — assemble directly.
                    if let Err(e) = state.assembler.assemble(&meta).await {
                        tracing::warn!("request_or_assemble: assemble (empty stream) failed: {e}");
                    }
                    return;
                }

                let folder_id = state.folder_id.clone().unwrap_or_default();
                let _ = dl.cmd_tx.try_send(DownloaderCmd::NeedChunks {
                    folder_id,
                    meta,
                    chunk_mds: chunk_md_pairs,
                });
            } else {
                // No downloader — try direct assembly (chunks must already be local).
                if let Err(e) = state.assembler.assemble(&meta).await {
                    tracing::warn!("request_or_assemble: assemble failed (no downloader): {e}");
                }
            }
        }
        _ => {
            // Empty, inline, or directory — no chunk download needed.
            if let Err(e) = state.assembler.assemble(&meta).await {
                tracing::warn!("request_or_assemble: assemble failed: {e}");
            }
        }
    }
}

/// Apply a remote `ObjectMetadata` to disk after conflict detection (§2.6).
///
/// Identical / LocalAhead → skip.  NewPath / NoConflict → assemble directly.
/// Conflict → resolve (LWT or hash-order), write winner, write conflict copy
/// of the local version when remote wins.
///
/// Returns [`ApplyOutcome::Deferred`] when the disk mtime is ahead of the
/// path index, indicating a local edit is in-flight but not yet snapshotted —
/// the caller must defer and retry after the next `SnapshotCreated` for this
/// path.
async fn apply_remote_meta(
    state: &BucketState,
    remote_meta: ObjectMetadata,
    all_peers_lwt_capable: bool,
    remote_device_name: &str,
    remote_short_peer_id: &str,
) -> ApplyOutcome {
    use librevault_core::proto::object_metadata::ObjectType;
    let remote_mtime = remote_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
    tracing::info!(
        "[apply_remote_meta] path={} remote_mtime={remote_mtime} local_head={} lwt_capable={all_peers_lwt_capable}",
        hex::encode(&remote_meta.path),
        state.last_snapshot_ref.as_ref().map(|r| hex::encode(&r.multihash[..4])).unwrap_or_else(|| "None".into()),
    );
    let outcome = state.detector.detect(state.last_snapshot_ref.as_ref(), &remote_meta);

    match outcome {
        ConflictOutcome::Identical => {
            tracing::info!("[apply_remote_meta] → Identical, skipping");
        }
        ConflictOutcome::LocalAhead => {
            tracing::info!(
                "[apply_remote_meta] → LocalAhead for path {} — skipping",
                hex::encode(&remote_meta.path),
            );
        }
        ConflictOutcome::NewPath => {
            // Guard: the snapshot chain has no entry for this path, but the file
            // may already exist on disk (e.g. both sides wrote offline and the
            // local indexer hasn't snapshotted it yet on this restart).
            // Defer until the indexer emits SnapshotCreated so detect() can
            // correctly classify as Conflict rather than NewPath.
            //
            // Skip for directories: their on-disk mtime diverges naturally
            // because the assembler creates them as a side effect of writing
            // child files.  Treating that as a pending user edit produces false
            // conflicts (B independently indexes the dir and announces a new
            // HaveMeta with B's creation mtime, which then syncs back to A as
            // a spurious conflict copy).
            if remote_meta.r#type != ObjectType::Directory as i32
                && has_pending_local_edit(state, &remote_meta.path).await
            {
                tracing::info!(
                    "[apply_remote_meta] → NewPath deferred (local file on disk, not yet indexed) path={}",
                    hex::encode(&remote_meta.path),
                );
                return ApplyOutcome::Deferred;
            }
            tracing::info!("[apply_remote_meta] → NewPath, assembling");
            let is_deletion = remote_meta.r#type == ObjectType::Deleted as i32;
            request_or_assemble(state, remote_meta.clone()).await;
            if is_deletion {
                return ApplyOutcome::DeletionApplied(remote_meta);
            }
        }
        ConflictOutcome::NoConflict => {
            // Guard: if disk mtime > path_index mtime the local indexer hasn't
            // finished snapshotting a local edit yet.  Applying the remote now
            // would silently overwrite uncommitted local work.  Defer until the
            // indexer emits SnapshotCreated for this path.
            // Directories are excluded for the same reason as in the NewPath arm.
            if remote_meta.r#type != ObjectType::Directory as i32
                && has_pending_local_edit(state, &remote_meta.path).await
            {
                tracing::info!(
                    "[apply_remote_meta] → NoConflict deferred (disk ahead of path_index) path={}",
                    hex::encode(&remote_meta.path),
                );
                return ApplyOutcome::Deferred;
            }
            tracing::info!("[apply_remote_meta] → NoConflict, assembling");
            let is_deletion = remote_meta.r#type == ObjectType::Deleted as i32;
            request_or_assemble(state, remote_meta.clone()).await;
            if is_deletion {
                return ApplyOutcome::DeletionApplied(remote_meta);
            }
        }
        ConflictOutcome::Conflict { local_meta, remote_meta: remote } => {
            use librevault_core::indexer::reference::ReferenceMaker;
            let remote_ref = remote.reference().1;
            let resolution = Resolver::new(all_peers_lwt_capable).resolve(local_meta, remote);
            let winner_ref = resolution.winner.reference().1;
            let remote_won = winner_ref == remote_ref;
            tracing::info!(
                "[apply_remote_meta] → Conflict! strategy={:?} remote_won={remote_won} \
                 winner_mtime={} loser_mtime={}",
                resolution.strategy,
                resolution.winner.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
                resolution.loser.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
            );

            tracing::info!(
                "Conflict resolved ({:?}) for path {}: winner_mtime={} loser_mtime={}",
                resolution.strategy,
                hex::encode(&resolution.winner.path),
                resolution.winner.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
                resolution.loser.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
            );

            let rel = PointerPath::from(resolution.winner.path.clone());
            let abs_path = match rel.as_path(Some(&state.root)) {
                Ok(p) => p,
                Err(_) => {
                    tracing::warn!("apply_remote_meta: invalid path bytes in winner");
                    return ApplyOutcome::Nothing;
                }
            };

            if remote_won {
                // Local version is the loser — copy it to a conflict-copy path
                // BEFORE the assembler archives and overwrites it.
                let local_device = local_hostname();
                let copy_path = conflict_copy_path(
                    &abs_path,
                    &resolution.loser,
                    &local_device,
                    "0000000", // Phase 2.x: replaced with actual local short peer_id
                );
                tracing::info!("[apply_remote_meta] remote wins → writing local conflict copy to {copy_path:?}");
                if let Err(e) = state.assembler.write_conflict_copy(&abs_path, &copy_path).await {
                    tracing::warn!("apply_remote_meta: write conflict copy failed: {e}");
                }
                let is_deletion = resolution.winner.r#type == ObjectType::Deleted as i32;
                let winner = resolution.winner;
                request_or_assemble(state, winner.clone()).await;
                if is_deletion {
                    return ApplyOutcome::DeletionApplied(winner);
                }
            } else {
                // Local version wins. Remote is the loser.
                // Write the remote loser's content to a conflict-copy path so the
                // user can inspect the discarded remote version.  For inline files
                // the content is embedded in the metadata and written immediately;
                // for chunked files this is a best-effort no-op (chunks may not
                // be locally cached yet — future phase will handle this).
                let copy_path = conflict_copy_path(
                    &abs_path,
                    &resolution.loser,
                    remote_device_name,
                    remote_short_peer_id,
                );
                tracing::info!("[apply_remote_meta] local wins → writing remote conflict copy to {copy_path:?}");
                if let Err(e) = state.assembler.assemble_conflict_copy(&resolution.loser, &copy_path).await {
                    tracing::warn!("apply_remote_meta: write remote conflict copy failed: {e}");
                }
                // Local winner is already on disk — no assembly needed.
            }
        }
    }
    ApplyOutcome::Nothing
}

/// Return `true` when the local file exists on disk and either:
/// - has never been indexed (path_index has no entry — in-flight first-time index), or
/// - its disk mtime is strictly ahead of the path index (in-flight re-index).
///
/// Both conditions mean a local edit has been accepted by the watcher but
/// `SnapshotCreated` has not yet fired.  Applying a remote meta now would
/// silently overwrite uncommitted local work.
async fn has_pending_local_edit(state: &BucketState, path_bytes: &[u8]) -> bool {
    let abs_path = match PointerPath::from(path_bytes.to_vec()).as_path(Some(&state.root)) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let disk_mtime = match fs::metadata(&abs_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
    {
        Some(d) => d.as_nanos() as i64,
        None => return false, // file absent on disk — no local version to protect
    };
    match state.path_index.get_mtime(path_bytes).await {
        None => true,               // file on disk but never snapshotted → first-time index pending
        Some(stored) => disk_mtime > stored, // disk ahead of last snapshot → re-index pending
    }
}

/// Return a human-readable local device name for conflict-copy filenames.
/// Uses the OS hostname; falls back to `"local"` when unavailable.
fn local_hostname() -> String {
    #[cfg(target_os = "windows")]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "local".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var("HOSTNAME").unwrap_or_else(|_| {
            let mut buf = [0u8; 256];
            // SAFETY: gethostname writes at most buf.len() bytes into a valid pointer.
            let ret = unsafe {
                libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len())
            };
            if ret == 0 {
                let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                String::from_utf8_lossy(&buf[..end]).to_string()
            } else {
                "local".to_string()
            }
        })
    }
}
