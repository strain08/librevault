//! [`ChunkBatchFlusher`] — coalesces received-chunk RocksDB writes into batches.
//!
//! Each `BlockReceived` event produces two RocksDB writes: one to [`EncStorage`]
//! and one to the persisted bitfield (`"downloader.recv:"` prefix).  Writing them
//! individually means one fsync round-trip per chunk.  This task accumulates
//! [`PendingWrite`] items sent via an mpsc channel and flushes them together with
//! [`rocksdb::WriteBatch`] every [`FLUSH_CHUNK_COUNT`] items or every
//! [`FLUSH_INTERVAL`], whichever comes first.
//!
//! Using a dedicated task (rather than a field on [`DownloaderState`]) means the
//! sender can be cheaply cloned and shared with future parallelized
//! `on_block_received` workers without any `Mutex`.

use std::sync::Arc;
use std::time::Duration;

use librevault_core::proto::meta::EncryptedData;
use librevault_core::proto::ReferenceHash;
use rocksdb::{DB, WriteBatch};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::warn;

use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::memory::MemoryStorage;

const FLUSH_CHUNK_COUNT: usize = 16;
const FLUSH_INTERVAL: Duration = Duration::from_millis(50);

// ── Public types ──────────────────────────────────────────────────────────────

/// A single chunk write deferred to the batch flusher.
pub struct PendingWrite {
    /// Key used for [`EncStorage`] and for evicting the chunk from [`MemoryStorage`].
    pub chunk_md_refh: ReferenceHash,
    /// Encrypted payload to persist.
    pub encrypted_data: EncryptedData,
    /// Ciphertext hash — key for the persisted bitfield entry.
    pub ct_hash: Vec<u8>,
}

pub enum FlusherCmd {
    Write(PendingWrite),
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// Handle to the [`ChunkBatchFlusher`] task.  Drop to shut it down (channel close
/// drains the remaining buffer before the task exits).
pub struct ChunkBatchFlusherHandle {
    pub tx: mpsc::Sender<FlusherCmd>,
    _task: JoinHandle<()>,
}

/// Spawn the flusher task.
///
/// - `enc_storage` — destination for encrypted chunk bytes.
/// - `bitfield_db` — RocksDB instance that holds the `"downloader.recv:"` bitfield.
/// - `memory_storage` — in-flight plaintext cache; chunks are evicted after being
///   persisted to `enc_storage`.
pub fn spawn_chunk_batch_flusher(
    enc_storage: Arc<EncStorage>,
    bitfield_db: Arc<DB>,
    memory_storage: Arc<MemoryStorage>,
) -> ChunkBatchFlusherHandle {
    let (tx, rx) = mpsc::channel(256);
    let task = tokio::spawn(run_flusher(rx, enc_storage, bitfield_db, memory_storage));
    ChunkBatchFlusherHandle { tx, _task: task }
}

// ── Task internals ────────────────────────────────────────────────────────────

async fn run_flusher(
    mut rx: mpsc::Receiver<FlusherCmd>,
    enc_storage: Arc<EncStorage>,
    bitfield_db: Arc<DB>,
    memory_storage: Arc<MemoryStorage>,
) {
    let mut buf: Vec<PendingWrite> = Vec::with_capacity(FLUSH_CHUNK_COUNT);
    let mut flush_tick = tokio::time::interval(FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    FlusherCmd::Write(item) => {
                        buf.push(item);
                        if buf.len() >= FLUSH_CHUNK_COUNT {
                            flush(&mut buf, &enc_storage, &bitfield_db, &memory_storage);
                        }
                    }
                    FlusherCmd::Flush(tx) => {
                        flush(&mut buf, &enc_storage, &bitfield_db, &memory_storage);
                        let _ = tx.send(());
                    }
                }
            }
            _ = flush_tick.tick() => {
                if !buf.is_empty() {
                    flush(&mut buf, &enc_storage, &bitfield_db, &memory_storage);
                }
            }
        }
    }
    // Channel closed — drain any remaining items.
    flush(&mut buf, &enc_storage, &bitfield_db, &memory_storage);
}

fn flush(
    buf: &mut Vec<PendingWrite>,
    enc_storage: &EncStorage,
    bitfield_db: &DB,
    memory_storage: &MemoryStorage,
) {
    if buf.is_empty() {
        return;
    }

    // Build enc_items for the batch write.
    let enc_items: Vec<(ReferenceHash, EncryptedData)> = buf
        .iter()
        .map(|w| (w.chunk_md_refh.clone(), w.encrypted_data.clone()))
        .collect();

    // Batch write to EncStorage; evict those that landed on disk from MemoryStorage.
    match enc_storage.put_many_raw(&enc_items) {
        Ok(written_refs) => {
            for refh in &written_refs {
                memory_storage.evict(refh);
            }
        }
        Err(e) => {
            warn!("ChunkBatchFlusher: enc batch write failed: {e} — chunks remain in MemoryStorage only");
            buf.clear();
            return;
        }
    }

    // Batch write bitfield entries.
    let mut batch = WriteBatch::default();
    for w in buf.iter() {
        let key = format!("downloader.recv:{}", hex::encode(&w.ct_hash));
        batch.put(key.as_bytes(), [0x01u8]);
    }
    if let Err(e) = bitfield_db.write(batch) {
        warn!("ChunkBatchFlusher: bitfield batch write failed: {e}");
    }

    buf.clear();
}
