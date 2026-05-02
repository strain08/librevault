//! `FolderEngine` — per-folder mediator that owns all per-folder subsystems
//! and presents a single typed interface to the outside world.
//!
//! External code interacts with a folder exclusively through [`FolderHandle`].
//! The engine task routes [`FolderCmd`] messages to the correct subsystem.

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::info;

use crate::bucket::BucketCmd;
use crate::downloader::DownloaderCmd;
use crate::p2p::P2PCmd;

pub mod builder;
pub use builder::spawn_folder_engine;

// ── Public command type ───────────────────────────────────────────────────────

/// Unified command type for external interactions with a folder engine.
/// P2P uses this type exclusively — it imports neither `BucketCmd` nor `DownloaderCmd`.
pub enum FolderCmd {
    // ── From P2P — metadata & blocks ──────────────────────────────────────
    /// A remote `ObjectMetadata` arrived; apply it to the local folder.
    MetaReceived {
        peer: libp2p::PeerId,
        meta: librevault_core::proto::ObjectMetadata,
        all_peers_lwt_capable: bool,
        remote_device_name: String,
        remote_short_peer_id: String,
    },
    /// Ciphertext blocks arrived from `peer`.
    BlocksReceived {
        folder_id: Vec<u8>,
        peer: libp2p::PeerId,
        chunks: Vec<(Vec<u8>, Vec<u8>)>, // (ct_hash, data)
    },
    /// Outbound block request failed; peer cannot serve these chunks.
    BlocksFailed {
        peer: libp2p::PeerId,
        ct_hashes: Vec<Vec<u8>>,
    },
    // ── From P2P — peer availability ───────────────────────────────────────
    /// Peer announced it has a chunk (HaveChunk gossip).
    PeerHasChunk {
        folder_id: Vec<u8>,
        peer: libp2p::PeerId,
        ct_hash: Vec<u8>,
    },
    /// Peer joined and completed authentication for this folder.
    PeerJoined { peer: libp2p::PeerId },
    /// Peer disconnected from this folder.
    PeerLeft { peer: libp2p::PeerId },
    /// Peer is choking us — suspend chunk requests to this peer.
    PeerChoked { peer: libp2p::PeerId },
    /// Peer unchoked us — may resume chunk requests.
    PeerUnchoked { peer: libp2p::PeerId },
    // ── From daemon / control API ──────────────────────────────────────────
    /// Force a full re-index of the folder root.
    ForceReindex,
    /// Query the current folder status (async request-reply).
    GetStatus(oneshot::Sender<FolderStatus>),
    /// Graceful shutdown: drain in-flight work, then return.
    Shutdown,
}

/// Summary status of a running folder engine.
pub struct FolderStatus {
    pub folder_id: Vec<u8>,
}

// ── Handle ────────────────────────────────────────────────────────────────────

/// Single external handle to a running folder engine task.
pub struct FolderHandle {
    cmd_tx: mpsc::Sender<FolderCmd>,
    join: JoinHandle<()>,
    folder_id: Vec<u8>,
}

impl FolderHandle {
    pub fn folder_id(&self) -> &[u8] {
        &self.folder_id
    }

    pub async fn force_reindex(&self) {
        let _ = self.cmd_tx.send(FolderCmd::ForceReindex).await;
    }

    pub async fn get_status(&self) -> Option<FolderStatus> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(FolderCmd::GetStatus(tx)).await;
        rx.await.ok()
    }

    /// Graceful shutdown: signal the engine, then await task exit.
    /// Called by `BucketRegistry::remove` and by `DaemonEngine::on_shutdown`.
    pub async fn shutdown(self) {
        let _ = self.cmd_tx.send(FolderCmd::Shutdown).await;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.join,
        )
        .await;
    }

    /// Expose the join handle for the supervision select in Step 7.
    /// Separate from shutdown() — supervision wants to detect exit, not trigger it.
    pub(crate) fn join_handle(&mut self) -> &mut JoinHandle<()> {
        &mut self.join
    }

    /// Consume the handle and return the underlying join handle.
    pub fn into_join_handle(self) -> JoinHandle<()> {
        self.join
    }

    pub(crate) fn new(
        cmd_tx: mpsc::Sender<FolderCmd>,
        join: JoinHandle<()>,
        folder_id: Vec<u8>,
    ) -> Self {
        Self { cmd_tx, join, folder_id }
    }
}

// ── Internal engine context ───────────────────────────────────────────────────

pub(crate) struct FolderCtx {
    pub(crate) bucket_tx: mpsc::Sender<BucketCmd>,
    pub(crate) downloader_tx: mpsc::Sender<DownloaderCmd>,
    pub(crate) p2p_tx: mpsc::Sender<P2PCmd>,
    pub(crate) folder_id: Vec<u8>,
}

// ── Engine task ───────────────────────────────────────────────────────────────

pub(crate) async fn run_folder(mut cmd_rx: mpsc::Receiver<FolderCmd>, ctx: FolderCtx) {
    let span = tracing::info_span!("folder_engine", folder = %hex::encode(&ctx.folder_id));
    let _guard = span.enter();

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                if on_cmd(cmd, &ctx).await {
                    break;
                }
            }
        }
    }

    info!(folder = %hex::encode(&ctx.folder_id), "folder engine shutting down");
    // Drop ctx (which drops senders), signalling inner tasks to stop.
    // Inner tasks terminate when their recv() returns None.
    drop(ctx);
    // Allow up to 1 s for inner tasks to drain their channels before we return.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

/// Returns `true` to signal the engine loop to exit.
async fn on_cmd(cmd: FolderCmd, ctx: &FolderCtx) -> bool {
    use crate::downloader::DownloaderCmd;
    match cmd {
        FolderCmd::MetaReceived {
            peer: _,
            meta,
            all_peers_lwt_capable,
            remote_device_name,
            remote_short_peer_id,
        } => {
            let _ = ctx
                .bucket_tx
                .send(BucketCmd::ApplyRemoteMeta {
                    meta,
                    all_peers_lwt_capable,
                    remote_device_name,
                    remote_short_peer_id,
                })
                .await;
        }
        FolderCmd::BlocksReceived { folder_id, peer, chunks } => {
            for (ct_hash, data) in chunks {
                let _ = ctx.downloader_tx.try_send(DownloaderCmd::BlockReceived {
                    folder_id: folder_id.clone(),
                    peer_id: peer,
                    ct_hash,
                    data,
                });
            }
        }
        FolderCmd::BlocksFailed { peer, ct_hashes } => {
            for ct_hash in ct_hashes {
                let _ = ctx.downloader_tx.try_send(DownloaderCmd::BlockFailed {
                    peer_id: peer,
                    ct_hash,
                });
            }
        }
        FolderCmd::PeerHasChunk { folder_id, peer, ct_hash } => {
            let _ = ctx.downloader_tx.try_send(DownloaderCmd::PeerHasChunk {
                folder_id,
                peer_id: peer,
                ct_hash,
            });
        }
        FolderCmd::PeerJoined { .. } => {}
        FolderCmd::PeerLeft { peer } => {
            let _ = ctx.downloader_tx.try_send(DownloaderCmd::PeerGone { peer_id: peer });
        }
        FolderCmd::PeerChoked { peer } => {
            let _ = ctx.downloader_tx.try_send(DownloaderCmd::PeerChoked { peer_id: peer });
        }
        FolderCmd::PeerUnchoked { peer } => {
            let _ = ctx.downloader_tx.try_send(DownloaderCmd::PeerUnchoked { peer_id: peer });
        }
        FolderCmd::ForceReindex => {
            let _ = ctx.bucket_tx.send(BucketCmd::ReindexAll).await;
        }
        FolderCmd::GetStatus(reply) => {
            let _ = reply.send(FolderStatus { folder_id: ctx.folder_id.clone() });
        }
        FolderCmd::Shutdown => return true,
    }
    false
}
