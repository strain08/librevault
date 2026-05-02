use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use librevault_core::secret::Secret;
use migration::{Migrator, MigratorTrait};
use rocksdb::{DB, DBCompressionType, Options};
use sea_orm::{ConnectOptions, Database};
use tokio::sync::mpsc;
use tracing::Instrument;

use crate::archive::Archiver;
use crate::assembler::Assembler;
use crate::bucket_state_store::BucketStateStore;
use crate::chunkstorage::ChunkProvider;
use crate::chunkstorage::chain::ChainStorage;
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::materialized::MaterializedFolder;
use crate::chunkstorage::memory::{DEFAULT_MAX_BYTES, MemoryStorage};
use crate::chunkstorage::open::OpenStorage;
use crate::conflict::ConflictDetector;
use crate::datastream_storage::DataStreamStorage;
use crate::directory_watcher::{WatcherChange, spawn_directory_watcher};
use crate::chunk_batch_flusher::spawn_chunk_batch_flusher;
use crate::downloader::{DownloaderEvent, DownloaderHandle, spawn_downloader};
use crate::indexer::IndexingEvent;
use crate::indexer::bucket::spawn_bucket_indexer;
use crate::indexer::pool::IndexerPool;
use crate::object_storage::ObjectMetadataStorage;
use crate::p2p::P2PCmd;
use crate::path_index::PathIndex;
use crate::signed_meta_storage::SignedMetaStorage;
use crate::snapshot_storage::SnapshotStorage;

use super::{BucketCmd, BucketConfig, BucketContext, BucketHandle, BucketState};

/// Resources produced by `spawn_bucket` that the `FolderEngine` needs to
/// register with the P2P layer and wire the downloader command channel.
pub(crate) struct BucketP2PResources {
    pub(crate) dss: Arc<DataStreamStorage>,
    pub(crate) uploader_store: Arc<dyn ChunkProvider>,
    pub(crate) enc_storage: Option<Arc<EncStorage>>,
    pub(crate) meta_store: Option<Arc<SignedMetaStorage>>,
    pub(crate) downloader: DownloaderHandle,
}

/// Initialize all per-bucket stores and spawn the bucket task.
///
/// Opens isolated RocksDB and SQLite stores inside `<root>/.librevault/`,
/// runs any pending migrations, then wires up the watcher and indexer pipeline.
///
/// Returns a `(BucketHandle, Option<BucketP2PResources>)`.
/// `BucketP2PResources` is `Some` when a secret and P2P channel are provided;
/// the caller (`spawn_folder_engine`) uses it to register with the P2P layer.
///
/// The simpler `spawn_bucket_simple` wrapper is provided for callers that do not
/// need P2P (e.g. `make-snapshot`).
pub async fn spawn_bucket(
    root: PathBuf,
    config: BucketConfig,
    p2p_cmd_tx: Option<mpsc::Sender<P2PCmd>>,
    secret: Option<Secret>,
) -> Result<(BucketHandle, Option<BucketP2PResources>)> {
    let pool = Arc::new(IndexerPool::new(config.indexer_preset));

    let meta_dir = root.join(".librevault");
    fs::create_dir_all(&meta_dir).context("failed to create .librevault directory")?;

    let db = {
        let mut opts = Options::default();
        opts.set_compression_type(DBCompressionType::Zstd);
        opts.create_if_missing(true);
        Arc::new(DB::open(&opts, meta_dir.join("index.rdb")).context("failed to open RocksDB index")?)
    };

    let rdb = {
        let sqlite_path = meta_dir.join("state.db3");
        let _ = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&sqlite_path);
        let url = format!(
            "sqlite:{}",
            sqlite_path.to_str().context("SQLite path contains non-UTF-8 characters")?
        );
        let mut conn_opts = ConnectOptions::new(url);
        conn_opts.sqlx_logging(false);
        let db = Database::connect(conn_opts).await.context("failed to connect to SQLite")?;
        Migrator::up(&db, None).await.context("failed to run database migrations")?;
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
    let ignorer = super::ignore::Ignorer::new(&root);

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

    let mut chain_providers: Vec<Arc<dyn ChunkProvider>> =
        vec![Arc::clone(&memory_storage) as Arc<dyn ChunkProvider>];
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
        enc_storage.clone(),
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
    let meta_store: Option<Arc<SignedMetaStorage>> = folder_id
        .as_ref()
        .map(|_| Arc::new(SignedMetaStorage::new(db.clone())));

    let (downloader_tx_for_ctx, p2p_resources) = match (p2p_cmd_tx.as_ref(), secret.as_ref(), folder_id.as_ref(), enc_storage.as_ref()) {
        (Some(p2p_tx), Some(sec), Some(fid), Some(enc)) => {
            let mut secrets = HashMap::new();
            secrets.insert(fid.clone(), sec.clone());
            let flusher = spawn_chunk_batch_flusher(
                Arc::clone(enc),
                db.clone(),
                memory_storage.clone(),
            );
            // Assembly relay: DownloaderEvent → BucketCmd::AssembleNow
            let (event_tx, mut event_rx) = mpsc::channel::<DownloaderEvent>(64);
            let relay_cmd_tx = cmd_tx.clone();
            tokio::spawn(async move {
                while let Some(ev) = event_rx.recv().await {
                    match ev {
                        DownloaderEvent::AssemblyReady { meta } => {
                            let _ = relay_cmd_tx.send(BucketCmd::AssembleNow { meta }).await;
                        }
                    }
                }
            });
            let uploader_store: Arc<dyn ChunkProvider> = Arc::new(ChainStorage::new(vec![
                Arc::clone(enc) as Arc<dyn ChunkProvider>,
                Arc::new(OpenStorage::new(ms.clone(), dss.clone())),
            ]));
            let dl = spawn_downloader(
                db.clone(),
                memory_storage.clone(),
                enc_storage.clone(),
                Some(flusher.tx),
                event_tx,
                p2p_tx.clone(),
                secrets,
            );
            // BucketContext only needs the sender (not the full handle).
            let dl_tx = dl.cmd_tx();
            let resources = BucketP2PResources {
                dss: dss.clone(),
                uploader_store,
                enc_storage: enc_storage.clone(),
                meta_store: meta_store.clone(),
                downloader: dl,
            };
            (Some(dl_tx), Some(resources))
        }
        _ => (None, None),
    };

    let ctx = BucketContext {
        root: root.clone(),
        archiver,
        snapstore,
        dss,
        objstore,
        ms,
        path_index,
        bucket_state_store,
        indexer,
        assembler,
        detector,
        _watcher: watcher,
        watcher_rx,
        downloader_tx: downloader_tx_for_ctx,
        secret,
        folder_id,
        p2p_cmd_tx,
        meta_store,
        enc_storage,
        cmd_tx: cmd_tx.clone(),
    };
    debug_assert!(
        ctx.secret.is_some() || ctx.enc_storage.is_none(),
        "enc_storage present without secret"
    );

    let state = BucketState::new(ignorer, persisted_last_snapshot_ref);

    tokio::spawn(
        super::run_bucket(cmd_rx, event_rx, ctx, state)
            .instrument(tracing::info_span!("bucket", root = %root.display())),
    );

    let handle = BucketHandle { cmd_tx };
    handle.reindex_all().await;
    Ok((handle, p2p_resources))
}

/// Simplified wrapper for callers that do not need P2P resources (e.g. `make-snapshot`).
pub async fn spawn_bucket_simple(
    root: PathBuf,
    config: BucketConfig,
    p2p_cmd_tx: Option<mpsc::Sender<P2PCmd>>,
    secret: Option<Secret>,
) -> Result<BucketHandle> {
    let (handle, _) = spawn_bucket(root, config, p2p_cmd_tx, secret).await?;
    Ok(handle)
}
