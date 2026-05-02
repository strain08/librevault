//! `spawn_folder_engine` — wire up all per-folder subsystems and return a
//! [`FolderHandle`].  This is the single entry point used by `daemon-rs`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use librevault_core::secret::Secret;
use tokio::sync::mpsc;

use crate::bucket::{BucketConfig, spawn_bucket};
use crate::downloader::DownloaderCmd;
use crate::p2p::{FolderConfig, P2PHandle};

use super::{FolderCmd, FolderCtx, FolderHandle, run_folder};

/// Initialize all per-folder subsystems and return a [`FolderHandle`].
///
/// 1. Creates the `FolderCmd` channel (this becomes the single P2P→folder conduit).
/// 2. Spawns the bucket, watcher, indexer, downloader, and assembler.
/// 3. Registers with the P2P layer via `RegisterFolder` (Step 6).
/// 4. Returns a `FolderHandle` wrapping the engine task.
pub async fn spawn_folder_engine(
    root: PathBuf,
    config: BucketConfig,
    secret: Secret,
    p2p: &P2PHandle,
) -> Result<FolderHandle> {
    let folder_id = secret.get_id();
    let p2p_cmd_tx = p2p.cmd_tx();

    // The FolderCmd channel is the single inbound conduit for P2P messages.
    let (cmd_tx, cmd_rx) = mpsc::channel::<FolderCmd>(256);

    let (bucket_handle, p2p_resources) = spawn_bucket(
        root,
        config,
        Some(p2p_cmd_tx.clone()),
        Some(secret.clone()),
    )
    .await
    .context("spawn_bucket failed")?;

    // Wire the downloader's cmd channel for FolderCtx routing.
    // The DownloaderHandle (task ownership) lives in p2p_resources until P2P registration.
    let (downloader_tx, downloader_handle) = if let Some(res) = p2p_resources {
        let dl_tx = res.downloader.cmd_tx();
        // Register the folder with P2P — provides all resources in one call.
        p2p.register_folder(FolderConfig {
            folder_id: folder_id.clone(),
            secret,
            folder_tx: cmd_tx.clone(),
            dss: Some(res.dss),
            chunk_store: Some(res.uploader_store),
            enc_storage: res.enc_storage,
            meta_store: res.meta_store,
        })
        .await;
        (dl_tx, Some(res.downloader))
    } else {
        let (dummy_tx, _dummy_rx) = mpsc::channel::<DownloaderCmd>(1);
        (dummy_tx, None)
    };
    let _ = downloader_handle; // FolderEngine owns the task; drops it on shutdown

    let ctx = FolderCtx {
        bucket_tx: bucket_handle.cmd_tx(),
        downloader_tx,
        p2p_tx: p2p_cmd_tx,
        folder_id: folder_id.clone(),
    };

    let join = tokio::spawn(run_folder(cmd_rx, ctx));

    Ok(FolderHandle::new(cmd_tx, join, folder_id))
}
