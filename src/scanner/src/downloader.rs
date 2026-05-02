//! §2.7 Chunk Downloader — tracks needed chunks and fetches them from peers.
//!
//! Runs as an independent Tokio task per folder.  Accepts commands from both the
//! bucket (new chunks needed) and the P2P layer (peer availability, received blocks).
//! Drives `BlockRequest` transmissions back through the P2P command channel and
//! triggers file assembly by sending `BucketCmd::AssembleNow` when all chunks for
//! a file are ready.
//!
//! # Scheduling (P6)
//!
//! A priority scorer picks the next batch of requests on every state change:
//! - **Rarity weight** — prefer chunks that fewer peers have (smaller denominator).
//! - **File completion bonus** — prefer chunks that complete a file >50% done.
//! - **Per-peer sliding window** — max `window_size` (default 8) in-flight per peer.
//!
//! # Persisted bitfield (P10 stub)
//!
//! Each received ciphertext chunk is marked in RocksDB (`"downloader.recv:"` prefix)
//! so that a restart can skip already-downloaded chunks.  Chunks are persisted to
//! [`EncStorage`] immediately after receipt, so the bitfield survives restarts.
//!
//! # Data-safety (Rule 3)
//!
//! On every `BlockReceived`:
//! 1. Ciphertext hash is verified: `BLAKE3(ciphertext) == ct_hash`.
//! 2. Ciphertext is decrypted with `AES-256-GCM-SIV` using the folder secret.
//! 3. Plaintext hash is verified: `BLAKE3(plaintext) == chunk_pt`.
//! Only then is the plaintext written to `MemoryStorage`.  Any mismatch re-queues
//! the chunk as `Needed` so it is requested from a different peer.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use librevault_core::encryption::EncryptedDataExt;
use librevault_core::indexer::reference::{ReferenceExt, ReferenceMaker};
use librevault_core::proto::object_metadata::Content;
use librevault_core::proto::{ChunkMetadata, EncryptedData, ObjectMetadata, ReferenceHash};
use librevault_core::secret::Secret;
use rocksdb::DB;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::chunk_batch_flusher::{FlusherCmd, PendingWrite};
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::memory::MemoryStorage;
use crate::chunkstorage::ChunkSink;
use crate::p2p::P2PCmd;

const WINDOW_SIZE: usize = 8;
const BATCH_SIZE: usize = 500;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const TIMEOUT_TICK: Duration = Duration::from_secs(5);

// ── Events emitted upward to FolderEngine ────────────────────────────────────

/// Events the Downloader sends to its parent (FolderEngine).
/// Replaces the old `bucket_cmd_tx` upward sender (Step 5).
pub enum DownloaderEvent {
    /// All chunks for `meta` are ready — trigger assembly.
    AssemblyReady { meta: librevault_core::proto::ObjectMetadata },
}

// ── Public types ──────────────────────────────────────────────────────────────

/// Commands sent to the Downloader task.
pub enum DownloaderCmd {
    /// Bucket informs the downloader that a newly-arrived remote `ObjectMetadata`
    /// requires chunks to be fetched.
    ///
    /// `chunk_mds` must be in the same order as the chunks in the file's
    /// `DataStream`.  Each entry is `(ct_hash_bytes, ChunkMetadata)`.
    NeedChunks {
        folder_id: Vec<u8>,
        meta: ObjectMetadata,
        chunk_mds: Vec<(Vec<u8>, ChunkMetadata)>,
    },
    /// P2P layer forwarded a `HaveChunk` gossipsub announcement from `peer_id`.
    PeerHasChunk {
        folder_id: Vec<u8>,
        peer_id: PeerId,
        ct_hash: Vec<u8>,
    },
    /// P2P layer delivered a completed `BlockReply` from `peer_id`.
    BlockReceived {
        folder_id: Vec<u8>,
        peer_id: PeerId,
        ct_hash: Vec<u8>,
        data: Vec<u8>,
    },
    /// A `BlockRequest` sent to `peer_id` has failed (OutboundFailure).
    BlockFailed {
        peer_id: PeerId,
        ct_hash: Vec<u8>,
    },
    /// Peer has disconnected — remove from availability maps.
    PeerGone { peer_id: PeerId },
    /// Peer sent a Choke signal — cancel in-flight requests to that peer (§2.9).
    PeerChoked { peer_id: PeerId },
    /// Peer sent an Unchoke signal — can request from that peer again (§2.9).
    PeerUnchoked { peer_id: PeerId },
}

/// Public handle to the Downloader task.
pub struct DownloaderHandle {
    _task: JoinHandle<()>,
    cmd_tx: mpsc::Sender<DownloaderCmd>,
}

impl DownloaderHandle {
    pub fn cmd_tx(&self) -> mpsc::Sender<DownloaderCmd> {
        self.cmd_tx.clone()
    }
}

/// Spawn the Downloader task for a single folder.
///
/// - `db` — the bucket's RocksDB instance (shared); used for `clear_received` on
///   file completion.
/// - `memory_storage` — in-flight plaintext chunk cache.
/// - `flusher_tx` — sender to the [`ChunkBatchFlusher`] task; chunks are forwarded
///   here after receipt for batched RocksDB persistence.  `None` when no symmetric
///   key is available (Verifier-only secret).
/// - `event_tx` — emits [`DownloaderEvent`] upward to the parent `FolderEngine`,
///   replacing the former upward `BucketCmd::AssembleNow` sender (Step 5).
/// - `p2p_cmd_tx` — used to send `P2PCmd::SendBlockRequest` to the P2P swarm.
/// - `secrets` — map of `folder_id → Secret` for decryption.
pub fn spawn_downloader(
    db: Arc<DB>,
    memory_storage: Arc<MemoryStorage>,
    enc_storage: Option<Arc<EncStorage>>,
    flusher_tx: Option<mpsc::Sender<FlusherCmd>>,
    event_tx: mpsc::Sender<DownloaderEvent>,
    p2p_cmd_tx: mpsc::Sender<P2PCmd>,
    secrets: HashMap<Vec<u8>, Secret>,
) -> DownloaderHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel::<DownloaderCmd>(512);

    let state = DownloaderState {
        needed_chunks: HashMap::new(),
        peer_availability: HashMap::new(),
        chunk_peer_count: HashMap::new(),
        in_flight: HashMap::new(),
        choked_peers: HashSet::new(),
        file_progress: HashMap::new(),
        ct_to_chunk_md: HashMap::new(),
        ct_to_folder_id: HashMap::new(),
        db,
        memory_storage,
        enc_storage,
        flusher_tx,
        event_tx,
        p2p_cmd_tx,
        secrets,
        window_size: WINDOW_SIZE,
        request_timeout: REQUEST_TIMEOUT,
    };

    let task = tokio::spawn(run_downloader(cmd_rx, state));
    DownloaderHandle { _task: task, cmd_tx }
}

// ── Internal types ────────────────────────────────────────────────────────────

#[derive(Clone)]
#[allow(dead_code)]
enum DownloadState {
    Needed,
    InFlight { peer: PeerId, sent_at: Instant },
    Done,
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct FileKey(Vec<u8>, Vec<u8>); // (folder_id, stream_ref multihash bytes)

struct FileProgress {
    meta: ObjectMetadata,
    folder_id: Vec<u8>,
    chunk_ct_hashes: Vec<Vec<u8>>, // ordered list of ct_hash bytes for this file
    done: HashSet<Vec<u8>>,
}

struct DownloaderState {
    needed_chunks: HashMap<Vec<u8>, DownloadState>,       // ct_hash → state
    peer_availability: HashMap<PeerId, HashSet<Vec<u8>>>, // peer → set of ct_hashes it has
    chunk_peer_count: HashMap<Vec<u8>, usize>,            // ct_hash → # peers that have it
    in_flight: HashMap<(PeerId, Vec<u8>), Instant>,       // (peer, ct_hash) → sent_at
    choked_peers: HashSet<PeerId>,                        // peers that are currently choking us (§2.9)
    file_progress: HashMap<FileKey, FileProgress>,        // per-file completion tracking
    ct_to_chunk_md: HashMap<Vec<u8>, ChunkMetadata>,      // ct_hash → ChunkMetadata (for decrypt)
    ct_to_folder_id: HashMap<Vec<u8>, Vec<u8>>,           // ct_hash → folder_id
    db: Arc<DB>,
    memory_storage: Arc<MemoryStorage>,
    enc_storage: Option<Arc<EncStorage>>,  // read-only: restart resume pre-check
    flusher_tx: Option<mpsc::Sender<FlusherCmd>>,
    event_tx: mpsc::Sender<DownloaderEvent>,  // upward channel to FolderEngine (Step 5)
    p2p_cmd_tx: mpsc::Sender<P2PCmd>,
    secrets: HashMap<Vec<u8>, Secret>,
    window_size: usize,
    request_timeout: Duration,
}

// ── Event loop ────────────────────────────────────────────────────────────────

async fn run_downloader(mut cmd_rx: mpsc::Receiver<DownloaderCmd>, mut state: DownloaderState) {
    let mut timeout_tick = tokio::time::interval(TIMEOUT_TICK);
    timeout_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    DownloaderCmd::NeedChunks { folder_id, meta, chunk_mds } => {
                        state.on_need_chunks(folder_id, meta, chunk_mds);
                    }
                    DownloaderCmd::PeerHasChunk { folder_id: _, peer_id, ct_hash } => {
                        state.on_peer_has_chunk(peer_id, ct_hash);
                    }
                    DownloaderCmd::BlockReceived { folder_id, peer_id, ct_hash, data } => {
                        state.on_block_received(folder_id, peer_id, ct_hash, data).await;
                    }
                    DownloaderCmd::BlockFailed { peer_id, ct_hash } => {
                        state.on_block_failed(peer_id, ct_hash);
                    }
                    DownloaderCmd::PeerGone { peer_id } => {
                        state.on_peer_gone(peer_id);
                    }
                    DownloaderCmd::PeerChoked { peer_id } => {
                        state.on_peer_choked(peer_id);
                    }
                    DownloaderCmd::PeerUnchoked { peer_id } => {
                        state.on_peer_unchoked(peer_id);
                    }
                }
            }

            _ = timeout_tick.tick() => {
                state.check_timeouts();
            }
        }
    }
}

// ── Command handlers ──────────────────────────────────────────────────────────

impl DownloaderState {
    fn on_need_chunks(
        &mut self,
        folder_id: Vec<u8>,
        meta: ObjectMetadata,
        chunk_mds: Vec<(Vec<u8>, ChunkMetadata)>,
    ) {
        // Derive the FileKey from the ObjectMetadata's stream_ref.
        let stream_ref_bytes = match &meta.content {
            Some(Content::StreamRef(r)) => r.multihash.clone(),
            _ => {
                warn!("on_need_chunks: meta has no stream_ref — ignoring");
                return;
            }
        };
        let file_key = FileKey(folder_id.clone(), stream_ref_bytes);

        let mut ct_hashes: Vec<Vec<u8>> = Vec::with_capacity(chunk_mds.len());
        let mut already_done: HashSet<Vec<u8>> = HashSet::new();

        for (ct_hash, cm) in chunk_mds {
            self.ct_to_chunk_md.insert(ct_hash.clone(), cm);
            self.ct_to_folder_id.insert(ct_hash.clone(), folder_id.clone());
            ct_hashes.push(ct_hash.clone());

            // Don't downgrade a Done chunk back to Needed.
            match self.needed_chunks.get(&ct_hash) {
                Some(DownloadState::Done) => {
                    already_done.insert(ct_hash);
                }
                None => {
                    // Pre-check EncStorage: if the chunk was downloaded in a prior
                    // session it is already persisted — no peer request needed.
                    let already_in_enc = if let Some(enc) = &self.enc_storage {
                        if let Some(cm) = self.ct_to_chunk_md.get(&ct_hash) {
                            let (_, chunk_md_refh) = cm.reference();
                            enc.get_raw(&chunk_md_refh).ok().flatten().is_some()
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if already_in_enc {
                        self.needed_chunks.insert(ct_hash.clone(), DownloadState::Done);
                        already_done.insert(ct_hash);
                    } else {
                        self.needed_chunks.insert(ct_hash, DownloadState::Needed);
                    }
                }
                Some(_) => {} // Already Needed or InFlight — leave it.
            }
        }

        // All chunks already in Done state → trigger assembly immediately.
        if already_done.len() == ct_hashes.len() {
            debug!(
                "on_need_chunks: all {} chunks already done for folder {} — assembling now",
                ct_hashes.len(),
                hex::encode(&folder_id),
            );
            // Clear Done state so a future re-download (e.g. same ct_hashes after GC)
            // falls through to the EncStorage pre-check rather than fast-pathing again.
            for ct in &ct_hashes {
                self.needed_chunks.remove(ct);
            }
            let _ = self.event_tx.try_send(DownloaderEvent::AssemblyReady { meta });
            return;
        }

        let progress = FileProgress {
            meta,
            folder_id,
            chunk_ct_hashes: ct_hashes,
            done: already_done,
        };
        self.file_progress.insert(file_key, progress);
        self.schedule_next();
    }

    fn on_peer_has_chunk(&mut self, peer_id: PeerId, ct_hash: Vec<u8>) {
        let count = self.chunk_peer_count.entry(ct_hash.clone()).or_insert(0);
        *count += 1;
        self.peer_availability.entry(peer_id).or_default().insert(ct_hash);
        self.schedule_next();
    }

    async fn on_block_received(
        &mut self,
        folder_id: Vec<u8>,
        peer_id: PeerId,
        ct_hash: Vec<u8>,
        data: Vec<u8>,
    ) {
        // — Rule 3, step 1: verify ciphertext hash ————————————————————————
        let actual_ct = ReferenceHash::from_serialized(&data);
        if actual_ct.multihash != ct_hash {
            warn!(
                "BlockReceived ct_hash mismatch for chunk {} — discarding (Rule 3)",
                hex::encode(&ct_hash),
            );
            self.requeue(&peer_id, &ct_hash);
            return;
        }

        // — Look up ChunkMetadata for encryption parameters ———————————————
        let cm = match self.ct_to_chunk_md.get(&ct_hash).cloned() {
            Some(c) => c,
            None => {
                warn!(
                    "BlockReceived: no ChunkMetadata for ct_hash {} — ignoring",
                    hex::encode(&ct_hash),
                );
                return;
            }
        };

        // — Decrypt ———————————————————————————————————————————————————————
        let secret = match self.secrets.get(&folder_id) {
            Some(s) => s,
            None => {
                warn!("BlockReceived: no secret for folder {}", hex::encode(&folder_id));
                return;
            }
        };
        let enc_key = match secret.get_symmetric_key() {
            Ok(k) => k,
            Err(e) => {
                warn!("BlockReceived: cannot get symmetric key: {e:?}");
                return;
            }
        };
        let encrypted_data = EncryptedData { metadata: cm.encryption_metadata.clone(), ciphertext: data };
        let plaintext = match encrypted_data.decrypt(enc_key) {
            Some(p) => p,
            None => {
                warn!(
                    "BlockReceived: decryption failed for chunk {} — re-queuing",
                    hex::encode(&ct_hash),
                );
                self.requeue(&peer_id, &ct_hash);
                return;
            }
        };

        // — Rule 3, step 2: verify plaintext hash —————————————————————————
        let expected_pt = match &cm.chunk_pt {
            Some(r) => r.clone(),
            None => {
                warn!(
                    "ChunkMetadata missing chunk_pt for ct_hash {} — ignoring",
                    hex::encode(&ct_hash),
                );
                return;
            }
        };
        let actual_pt = ReferenceHash::from_serialized(&plaintext);
        if actual_pt != expected_pt {
            warn!(
                "BlockReceived plaintext hash mismatch for chunk {} — discarding (Rule 3)",
                hex::encode(&ct_hash),
            );
            self.requeue(&peer_id, &ct_hash);
            return;
        }

        // — Store in MemoryStorage keyed by chunk_md_refh ————————————————
        // The assembler (and OpenStorage) look up chunks by ChunkMetadata reference
        // hash, so we must use that as the key rather than expected_pt (chunk_pt).
        let (_, chunk_md_refh) = cm.reference();
        if let Err(e) = self.memory_storage.put(&chunk_md_refh, plaintext.clone()).await {
            warn!("BlockReceived: MemoryStorage put failed for {}: {e}", hex::encode(&ct_hash));
            self.requeue(&peer_id, &ct_hash);
            return;
        }

        // — Forward to batch flusher for deferred RocksDB persistence ————————
        // The flusher coalesces writes into a single WriteBatch (every
        // FLUSH_CHUNK_COUNT items or FLUSH_INTERVAL ms) and evicts chunks from
        // MemoryStorage once they have landed on disk.
        if let Some(tx) = &self.flusher_tx {
            let pw = PendingWrite {
                chunk_md_refh: chunk_md_refh.clone(),
                encrypted_data,
                ct_hash: ct_hash.clone(),
            };
            if tx.try_send(FlusherCmd::Write(pw)).is_err() {
                warn!(
                    "BlockReceived: flusher channel full for chunk {} — chunk persisted in MemoryStorage only",
                    hex::encode(&ct_hash),
                );
            }
        }

        // — Update download state —————————————————————————————————————————
        self.in_flight.remove(&(peer_id, ct_hash.clone()));
        self.needed_chunks.insert(ct_hash.clone(), DownloadState::Done);

        debug!("BlockReceived: stored chunk {}", hex::encode(&ct_hash));

        // — Check file completion ——————————————————————————————————————————
        let mut completed_keys: Vec<FileKey> = Vec::new();
        for (key, progress) in &mut self.file_progress {
            if progress.chunk_ct_hashes.contains(&ct_hash) {
                progress.done.insert(ct_hash.clone());
                if progress.done.len() == progress.chunk_ct_hashes.len() {
                    completed_keys.push(key.clone());
                }
            }
        }
        for key in &completed_keys {
            if let Some(progress) = self.file_progress.remove(key) {
                // §2.7 — if a flusher is active, we MUST wait for it to finish
                // persisting all chunks to EncStorage BEFORE triggering assembly.
                // This ensures that the Assembler can reliably evict them from
                // EncStorage once they are materialized into the user file.
                if let Some(tx) = &self.flusher_tx {
                    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                    if tx.send(FlusherCmd::Flush(reply_tx)).await.is_ok() {
                        let _ = reply_rx.await;
                        debug!("Downloader: flush complete, triggering assembly");
                    }
                }

                // Clean up bitfield entries and Done state for this file's chunks.
                // Done state must be cleared so that a resurrection (same ct_hashes,
                // GC'd enc storage) doesn't fast-path to AssembleNow with no chunks.
                for ct in &progress.chunk_ct_hashes {
                    clear_received(&self.db, ct);
                    self.needed_chunks.remove(ct);
                }
                debug!(
                    "All chunks ready for file {:?} in folder {} — triggering assembly",
                    hex::encode(&progress.meta.path),
                    hex::encode(&progress.folder_id),
                );
                let _ = self.event_tx.try_send(DownloaderEvent::AssemblyReady { meta: progress.meta });
            }
        }

        self.schedule_next();
    }

    fn on_block_failed(&mut self, peer_id: PeerId, ct_hash: Vec<u8>) {
        debug!(
            "BlockFailed from peer {} for chunk {} — evicting peer from availability and re-queuing",
            peer_id,
            hex::encode(&ct_hash),
        );
        // Remove this chunk from the peer's announced set so schedule_next does not
        // immediately re-dispatch to a peer that just signalled it cannot serve the chunk.
        // If the peer later acquires the chunk it will re-announce via HaveChunk.
        if let Some(peer_chunks) = self.peer_availability.get_mut(&peer_id) {
            if peer_chunks.remove(&ct_hash) {
                if let Some(count) = self.chunk_peer_count.get_mut(&ct_hash) {
                    *count = count.saturating_sub(1);
                }
            }
        }
        self.requeue(&peer_id, &ct_hash);
    }

    fn on_peer_gone(&mut self, peer_id: PeerId) {
        self.choked_peers.remove(&peer_id);

        // Remove peer from all availability tracking.
        if let Some(chunks) = self.peer_availability.remove(&peer_id) {
            for ct_hash in &chunks {
                if let Some(count) = self.chunk_peer_count.get_mut(ct_hash) {
                    *count = count.saturating_sub(1);
                }
            }
        }

        // Move any in-flight requests to this peer back to Needed.
        let to_requeue: Vec<Vec<u8>> = self
            .in_flight
            .keys()
            .filter(|(p, _)| p == &peer_id)
            .map(|(_, ct)| ct.clone())
            .collect();
        for ct_hash in to_requeue {
            self.in_flight.remove(&(peer_id.clone(), ct_hash.clone()));
            self.needed_chunks.insert(ct_hash, DownloadState::Needed);
        }

        self.schedule_next();
    }

    fn on_peer_choked(&mut self, peer_id: PeerId) {
        debug!("Downloader: peer {} choked us — re-queuing in-flight", peer_id);
        self.choked_peers.insert(peer_id.clone());

        // Move all in-flight requests to this peer back to Needed so they are
        // re-requested from a different peer on the next schedule pass.
        let to_requeue: Vec<Vec<u8>> = self
            .in_flight
            .keys()
            .filter(|(p, _)| p == &peer_id)
            .map(|(_, ct)| ct.clone())
            .collect();
        for ct_hash in to_requeue {
            self.in_flight.remove(&(peer_id.clone(), ct_hash.clone()));
            self.needed_chunks.insert(ct_hash, DownloadState::Needed);
        }

        self.schedule_next();
    }

    fn on_peer_unchoked(&mut self, peer_id: PeerId) {
        debug!("Downloader: peer {} unchoked us — resuming requests", peer_id);
        self.choked_peers.remove(&peer_id);
        self.schedule_next();
    }

    fn check_timeouts(&mut self) {
        let now = Instant::now();
        let timed_out: Vec<(PeerId, Vec<u8>)> = self
            .in_flight
            .iter()
            .filter(|(_, sent_at)| now.duration_since(**sent_at) > self.request_timeout)
            .map(|(k, _)| k.clone())
            .collect();

        if !timed_out.is_empty() {
            debug!("Downloader: {} requests timed out — re-queuing", timed_out.len());
        }

        for (peer_id, ct_hash) in timed_out {
            self.in_flight.remove(&(peer_id, ct_hash.clone()));
            self.needed_chunks.insert(ct_hash, DownloadState::Needed);
        }

        if !self.in_flight.is_empty() || !self.needed_chunks.is_empty() {
            self.schedule_next();
        }
    }

    // ── Scheduler (P6) ────────────────────────────────────────────────────────

    fn schedule_next(&mut self) {
        // Count current in-flight requests per peer.
        let mut peer_inflight: HashMap<PeerId, usize> = HashMap::new();
        for (peer, _) in self.in_flight.keys() {
            *peer_inflight.entry(peer.clone()).or_insert(0) += 1;
        }

        // Compute file-completion bonus per ct_hash.
        // +100 if the file is already >50% complete (prefer finishing it).
        let mut completion_bonus: HashMap<Vec<u8>, i32> = HashMap::new();
        for progress in self.file_progress.values() {
            if progress.chunk_ct_hashes.is_empty() {
                continue;
            }
            let pct = (progress.done.len() * 100) / progress.chunk_ct_hashes.len();
            let bonus: i32 = if pct > 50 { 100 } else { 0 };
            for ct_hash in &progress.chunk_ct_hashes {
                // Only score chunks still needed.
                if matches!(self.needed_chunks.get(ct_hash), Some(DownloadState::Needed)) {
                    completion_bonus.entry(ct_hash.clone()).or_insert(bonus);
                }
            }
        }

        // Collect (score, peer_id, ct_hash) candidates.
        let mut candidates: Vec<(i32, PeerId, Vec<u8>)> = Vec::new();
        for (ct_hash, state) in &self.needed_chunks {
            if !matches!(state, DownloadState::Needed) {
                continue;
            }
            let peer_count = self.chunk_peer_count.get(ct_hash).copied().unwrap_or(0);
            if peer_count == 0 {
                continue; // No peer has announced this chunk yet.
            }
            let rarity_score = (100 / peer_count.max(1)) as i32;
            let bonus = completion_bonus.get(ct_hash).copied().unwrap_or(0);

            for (peer, peer_chunks) in &self.peer_availability {
                if self.choked_peers.contains(peer) {
                    continue; // Peer is choking us — cannot request (§2.9).
                }
                if !peer_chunks.contains(ct_hash) {
                    continue;
                }
                let inflight_count = peer_inflight.get(peer).copied().unwrap_or(0);
                if inflight_count >= self.window_size {
                    continue; // Window full for this peer.
                }
                let score = bonus + rarity_score - (inflight_count as i32 * 10);
                candidates.push((score, peer.clone(), ct_hash.clone()));
            }
        }

        // Sort highest-score first.
        candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let mut peer_batches: HashMap<PeerId, Vec<Vec<u8>>> = HashMap::new();

        for (_, peer_id, ct_hash) in candidates {
            // Re-check state (might have been transitioned earlier in this pass).
            if !matches!(self.needed_chunks.get(&ct_hash), Some(DownloadState::Needed)) {
                continue;
            }

            // Re-check window (may have grown from earlier iterations in this pass).
            let inflight = peer_inflight.get(&peer_id).copied().unwrap_or(0);
            if inflight >= self.window_size {
                continue;
            }

            let batch = peer_batches.entry(peer_id.clone()).or_default();
            if batch.len() < BATCH_SIZE {
                batch.push(ct_hash.clone());

                self.needed_chunks.insert(
                    ct_hash.clone(),
                    DownloadState::InFlight { peer: peer_id.clone(), sent_at: Instant::now() },
                );
                self.in_flight.insert((peer_id.clone(), ct_hash), Instant::now());
                // Note: we don't increment peer_inflight here; this allows one pass
                // to fill a batch of 500. Subsequent passes will see inflight >= window_size
                // and wait for completion.
            }
        }

        for (peer_id, ct_hashes) in peer_batches {
            let folder_id = self
                .ct_to_folder_id
                .get(&ct_hashes[0])
                .cloned()
                .unwrap_or_default();

            debug!(
                "Downloader: sending batch of {} BlockRequests to {} for folder {}",
                ct_hashes.len(),
                peer_id,
                hex::encode(&folder_id),
            );

            let _ = self.p2p_cmd_tx.try_send(P2PCmd::SendBlockRequest {
                peer_id,
                folder_id,
                ct_hashes,
            });
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn requeue(&mut self, peer_id: &PeerId, ct_hash: &[u8]) {
        self.in_flight.remove(&(peer_id.clone(), ct_hash.to_vec()));
        self.needed_chunks.insert(ct_hash.to_vec(), DownloadState::Needed);
        self.schedule_next();
    }
}

// ── RocksDB bitfield helpers (P10) ────────────────────────────────────────────

fn clear_received(db: &DB, ct_hash: &[u8]) {
    let key = format!("downloader.recv:{}", hex::encode(ct_hash));
    let _ = db.delete(key.as_bytes());
}

fn _is_received(db: &DB, ct_hash: &[u8]) -> bool {
    let key = format!("downloader.recv:{}", hex::encode(ct_hash));
    db.get(key.as_bytes()).unwrap_or(None).is_some()
}
