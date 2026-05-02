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

use std::time::Duration;

use librevault_core::proto::ObjectMetadata;
use tokio::sync::mpsc;

use crate::archive::ArchivePolicy;
use crate::indexer::IndexingEvent;
use crate::indexer::preset::IndexerPreset;

mod builder;
mod context;
pub mod ignore;
mod state;
mod sync_engine;

pub use builder::{spawn_bucket, spawn_bucket_simple};
pub(crate) use context::BucketContext;
pub(crate) use state::BucketState;

const DEBOUNCE_MS: u64 = 500;
const TICK_MS: u64 = 100;

/// Per-folder configuration supplied when a bucket is registered.
#[derive(Clone, Debug, Default)]
pub struct BucketConfig {
    pub archive_policy: ArchivePolicy,
    pub indexer_preset: IndexerPreset,
}

/// Commands that can be sent to a bucket task.
#[derive(Debug)]
pub enum BucketCmd {
    /// Walk every file in the bucket root and submit an indexing task for each.
    ReindexAll,
    /// Apply a remote `ObjectMetadata` to the local filesystem, performing
    /// conflict detection and resolution first (§2.6).
    ApplyRemoteMeta {
        meta: ObjectMetadata,
        all_peers_lwt_capable: bool,
        remote_device_name: String,
        remote_short_peer_id: String,
    },
    /// Triggered by the Downloader when all chunks for a file are ready (§2.7).
    AssembleNow { meta: ObjectMetadata },
    /// Dump full runtime state to a structured log line for diagnostics.
    DumpState,
}

/// A remote `ApplyRemoteMeta` deferred because a local edit is in-flight.
/// Re-queued when `SnapshotCreated` fires for the same path.
struct DeferredMeta {
    meta: ObjectMetadata,
    all_peers_lwt_capable: bool,
    remote_device_name: String,
    remote_short_peer_id: String,
}

/// Public handle to a running bucket task.
pub struct BucketHandle {
    cmd_tx: mpsc::Sender<BucketCmd>,
}

impl BucketHandle {
    pub fn cmd_tx(&self) -> mpsc::Sender<BucketCmd> {
        self.cmd_tx.clone()
    }

    pub async fn reindex_all(&self) {
        let _ = self.cmd_tx.send(BucketCmd::ReindexAll).await;
    }

    pub async fn apply_remote_meta(
        &self,
        meta: ObjectMetadata,
        all_peers_lwt_capable: bool,
        remote_device_name: String,
        remote_short_peer_id: String,
    ) {
        let _ = self
            .cmd_tx
            .send(BucketCmd::ApplyRemoteMeta {
                meta,
                all_peers_lwt_capable,
                remote_device_name,
                remote_short_peer_id,
            })
            .await;
    }
}

pub(crate) async fn run_bucket(
    mut cmd_rx: mpsc::Receiver<BucketCmd>,
    mut event_rx: mpsc::Receiver<IndexingEvent>,
    mut ctx: BucketContext,
    mut state: BucketState,
) {
    let span = tracing::info_span!("bucket", root = %ctx.root.display());
    let _guard = span.enter();

    let mut debounce_tick = tokio::time::interval(Duration::from_millis(TICK_MS));
    debounce_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                sync_engine::on_cmd(cmd, &ctx, &mut state).await;
            }
            event = event_rx.recv() => {
                let Some(event) = event  else { break };
                sync_engine::on_event(event, &ctx, &mut state).await;
            }
            change = ctx.watcher_rx.recv() => {
                let Some(change) = change else { break };
                sync_engine::on_watcher(change, &ctx, &mut state);
            }
            _ = debounce_tick.tick() => {
                sync_engine::on_tick(&ctx, &mut state).await;
            }
        }
    }
}
