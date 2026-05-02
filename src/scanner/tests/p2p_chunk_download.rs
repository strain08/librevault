//! §2.7 Chunk Downloader integration tests.
//!
//! Tests the full decrypt-verify-store pipeline at the Downloader boundary.
//! No P2P stack required: commands are injected directly through `DownloaderCmd`.
//!
//! Test inventory:
//!
//! - `downloader_decrypt_and_store_chunk` — `NeedChunks` + `PeerHasChunk` + `BlockReceived`
//!   drives the scheduler to emit `SendBlockRequest`, then decrypts and stores the
//!   plaintext in `MemoryStorage`, then emits `AssembleNow`.
//!
//! - `downloader_rejects_corrupt_ciphertext` — corrupted `data` field triggers
//!   ct_hash mismatch and re-queues the chunk.
//!
//! - `downloader_rejects_bad_plaintext_hash` — decryption succeeds but BLAKE3 of
//!   plaintext doesn't match `chunk_pt` → re-queued.
//!
//! - `downloader_schedules_rarer_chunk_first` — given two chunks where one is
//!   available from only one peer and the other from two peers, the rarer one is
//!   requested first.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use libp2p::PeerId;
use librevault_core::chunk::{ChunkProvider, ChunkSink};
use librevault_core::encryption::EncryptedDataExt;
use librevault_core::indexer::chunk_metadata::ChunkMetadataIndexer;
use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::proto::object_metadata::{Content, ObjectType};
use librevault_core::proto::{ChunkMetadata, EncryptedData, ObjectMetadata, ReferenceHash};
use librevault_core::secret::Secret;
use rocksdb::{DBCompressionType, Options, DB};
use scanner::bucket::BucketCmd;
use scanner::chunkstorage::memory::MemoryStorage;
use scanner::chunk_batch_flusher::spawn_chunk_batch_flusher;
use scanner::downloader::{DownloaderCmd, spawn_downloader, DownloaderEvent};
use scanner::p2p::P2PCmd;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn open_tmp_db(dir: &TempDir) -> Arc<DB> {
    let mut opts = Options::default();
    opts.set_compression_type(DBCompressionType::Zstd);
    opts.create_if_missing(true);
    Arc::new(DB::open(&opts, dir.path().join("index.rdb")).unwrap())
}

/// Produce a `ChunkMetadata` and the raw ciphertext bytes for a chunk.
///
/// Returns `(ct_hash_bytes, chunk_md, ciphertext_bytes, plaintext_bytes)`.
fn make_chunk(
    plaintext: &[u8],
    secret: &Secret,
) -> (Vec<u8>, ChunkMetadata, Vec<u8>, Vec<u8>) {
    let key = secret.get_symmetric_key().expect("symmetric key");
    let cm = ChunkMetadata::compute_from_buf(plaintext, key, 0);

    // Reconstruct the ciphertext from the stored nonce.
    let enc_meta = cm.encryption_metadata.clone();
    let ed = EncryptedData::encrypt(plaintext, key, enc_meta.unwrap());
    let ciphertext = ed.ciphertext.clone();

    let ct_hash = cm.chunk.as_ref().expect("chunk must be set").multihash.clone();
    (ct_hash, cm, ciphertext, plaintext.to_vec())
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Full happy-path: the Downloader receives a NeedChunks request, a peer
/// announces the chunk, the downloader schedules a BlockRequest, and on receipt
/// decrypts + stores the chunk in MemoryStorage and emits AssembleNow.
#[tokio::test(flavor = "multi_thread")]
async fn downloader_decrypt_and_store_chunk() {
    let secret = Secret::random();
    let folder_id = secret.get_id();
    let peer_id = PeerId::random();

    let plaintext = b"hello world chunk data for testing";
    let (ct_hash, cm, ciphertext, plaintext_bytes) = make_chunk(plaintext, &secret);

    let mem = Arc::new(MemoryStorage::with_default_budget());
    let dir = TempDir::new().unwrap();
    let db = open_tmp_db(&dir);

    let (event_tx, mut event_rx) = mpsc::channel::<DownloaderEvent>(16);
    let (p2p_tx, mut p2p_rx) = mpsc::channel::<P2PCmd>(16);

    let mut secrets = HashMap::new();
    secrets.insert(folder_id.clone(), secret.clone());

    let dl = spawn_downloader(db, Arc::clone(&mem), None, None, event_tx, p2p_tx, secrets);

    // Tell the downloader we need this chunk.
    let meta = ObjectMetadata {
        r#type: ObjectType::File as i32,
        path: b"test.bin".to_vec(),
        content: Some(Content::StreamRef(ReferenceHash { multihash: vec![1, 2, 3] })),
        ..Default::default()
    };
    dl.cmd_tx()
        .send(DownloaderCmd::NeedChunks {
            folder_id: folder_id.clone(),
            meta: meta.clone(),
            chunk_mds: vec![(ct_hash.clone(), cm.clone())],
        })
        .await
        .unwrap();

    // Announce chunk availability from a peer.
    dl.cmd_tx()
        .send(DownloaderCmd::PeerHasChunk {
            folder_id: folder_id.clone(),
            peer_id,
            ct_hash: ct_hash.clone(),
        })
        .await
        .unwrap();

    // Expect a SendBlockRequest to arrive on the P2P channel.
    let block_req = timeout(Duration::from_secs(3), p2p_rx.recv())
        .await
        .expect("SendBlockRequest must arrive within 3s")
        .expect("p2p channel must not close");

    let req_ct_hash = match &block_req {
        P2PCmd::SendBlockRequest { ct_hashes, .. } => ct_hashes[0].clone(),
        _ => panic!("Expected SendBlockRequest"),
    };
    assert_eq!(req_ct_hash, ct_hash, "BlockRequest must target the correct ct_hash");

    // Deliver the block reply (raw ciphertext from peer).
    dl.cmd_tx()
        .send(DownloaderCmd::BlockReceived {
            folder_id: folder_id.clone(),
            peer_id,
            ct_hash: ct_hash.clone(),
            data: ciphertext,
        })
        .await
        .unwrap();

    // Expect AssemblyReady on the event channel.
    let event = timeout(Duration::from_secs(3), event_rx.recv())
        .await
        .expect("AssemblyReady must arrive within 3s")
        .expect("event channel must not close");

    assert!(
        matches!(event, DownloaderEvent::AssemblyReady { .. }),
        "Downloader must emit AssemblyReady"
    );

    // Verify the plaintext is now in MemoryStorage.
    // The downloader stores chunks keyed by ChunkMetadata reference hash
    // (matching how the assembler and OpenStorage look them up).
    let (_, chunk_md_refh) = cm.reference();
    let result = ChunkProvider::get(mem.as_ref(), &chunk_md_refh, None)
        .await
        .expect("plaintext must be in MemoryStorage");
    assert_eq!(result.chunk, plaintext_bytes, "stored plaintext must match original");
}

/// Verify that when EncStorage is provided, the downloader persists chunks to it
/// (using put_raw) and then evicts them from MemoryStorage to save RAM.
#[tokio::test(flavor = "multi_thread")]
async fn downloader_persists_to_enc_storage() {
    let secret = Secret::random();
    let folder_id = secret.get_id();
    let peer_id = PeerId::random();

    let plaintext = b"large chunk for disk persistence";
    let (ct_hash, cm, ciphertext, plaintext_bytes) = make_chunk(plaintext, &secret);
    let (_, chunk_md_refh) = cm.reference();

    let mem = Arc::new(MemoryStorage::with_default_budget());
    let dir = TempDir::new().unwrap();
    let db = open_tmp_db(&dir);
    
    // Setup EncStorage
    let enc_db_path = dir.path().join("enc.db");
    let mut enc_opts = Options::default();
    enc_opts.create_if_missing(true);
    let enc_db = Arc::new(DB::open(&enc_opts, &enc_db_path).unwrap());
    let enc = Arc::new(scanner::chunkstorage::enc::EncStorage::new(enc_db, secret.clone()));

    let (event_tx, mut event_rx) = mpsc::channel::<DownloaderEvent>(16);
    let (p2p_tx, _p2p_rx) = mpsc::channel::<P2PCmd>(16);

    let mut secrets = HashMap::new();
    secrets.insert(folder_id.clone(), secret.clone());

    let flusher = spawn_chunk_batch_flusher(Arc::clone(&enc), db.clone(), Arc::clone(&mem));
    let dl = spawn_downloader(db, Arc::clone(&mem), Some(Arc::clone(&enc)), Some(flusher.tx), event_tx, p2p_tx, secrets);

    // 1. Request chunk
    let meta = ObjectMetadata {
        r#type: ObjectType::File as i32,
        path: b"persist.bin".to_vec(),
        content: Some(Content::StreamRef(ReferenceHash { multihash: vec![7, 7, 7] })),
        ..Default::default()
    };
    dl.cmd_tx()
        .send(DownloaderCmd::NeedChunks {
            folder_id: folder_id.clone(),
            meta,
            chunk_mds: vec![(ct_hash.clone(), cm.clone())],
        })
        .await
        .unwrap();

    // 2. Peer has chunk
    dl.cmd_tx()
        .send(DownloaderCmd::PeerHasChunk {
            folder_id: folder_id.clone(),
            peer_id,
            ct_hash: ct_hash.clone(),
        })
        .await
        .unwrap();

    // 3. Receive block
    dl.cmd_tx()
        .send(DownloaderCmd::BlockReceived {
            folder_id: folder_id.clone(),
            peer_id,
            ct_hash: ct_hash.clone(),
            data: ciphertext,
        })
        .await
        .unwrap();

    // 4. Expect AssemblyReady
    let _ = timeout(Duration::from_secs(3), event_rx.recv()).await.unwrap();

    // 5. Wait for the batch flusher to commit writes (flush interval is 50ms).
    sleep(Duration::from_millis(200)).await;

    // 6. Verify it's in EncStorage
    let res = enc.get(&chunk_md_refh, None).await.expect("must be in EncStorage");
    assert_eq!(res.chunk, plaintext_bytes);

    // 7. Verify it was EVICTED from MemoryStorage (flusher does this after disk write)
    assert!(!mem.has(&chunk_md_refh).await.unwrap(), "must be evicted from memory");
}

/// A BlockReply with corrupted ciphertext must be rejected: ct_hash mismatch
/// causes the chunk to be re-queued (another SendBlockRequest follows).
#[tokio::test(flavor = "multi_thread")]
async fn downloader_rejects_corrupt_ciphertext() {
    let secret = Secret::random();
    let folder_id = secret.get_id();
    let peer_id = PeerId::random();

    let plaintext = b"integrity test chunk";
    let (ct_hash, cm, _ciphertext, _) = make_chunk(plaintext, &secret);

    let mem = Arc::new(MemoryStorage::with_default_budget());
    let dir = TempDir::new().unwrap();
    let db = open_tmp_db(&dir);

    let (event_tx, _event_rx) = mpsc::channel::<DownloaderEvent>(16);
    let (p2p_tx, mut p2p_rx) = mpsc::channel::<P2PCmd>(64);

    let mut secrets = HashMap::new();
    secrets.insert(folder_id.clone(), secret.clone());

    let dl = spawn_downloader(db, Arc::clone(&mem), None, None, event_tx, p2p_tx, secrets);

    let meta = ObjectMetadata {
        r#type: ObjectType::File as i32,
        path: b"file.bin".to_vec(),
        content: Some(Content::StreamRef(ReferenceHash { multihash: vec![9] })),
        ..Default::default()
    };
    dl.cmd_tx()
        .send(DownloaderCmd::NeedChunks {
            folder_id: folder_id.clone(),
            meta,
            chunk_mds: vec![(ct_hash.clone(), cm)],
        })
        .await
        .unwrap();
    dl.cmd_tx()
        .send(DownloaderCmd::PeerHasChunk {
            folder_id: folder_id.clone(),
            peer_id,
            ct_hash: ct_hash.clone(),
        })
        .await
        .unwrap();

    // Consume the first SendBlockRequest.
    let _first = timeout(Duration::from_secs(3), p2p_rx.recv())
        .await
        .expect("first BlockRequest must arrive")
        .unwrap();

    // Deliver corrupted data (wrong bytes).
    dl.cmd_tx()
        .send(DownloaderCmd::BlockReceived {
            folder_id: folder_id.clone(),
            peer_id,
            ct_hash: ct_hash.clone(),
            data: b"this is completely wrong data".to_vec(),
        })
        .await
        .unwrap();

    // The downloader must re-queue the chunk and send a second BlockRequest.
    let second = timeout(Duration::from_secs(3), p2p_rx.recv())
        .await
        .expect("second BlockRequest must arrive after reject")
        .unwrap();

    assert!(
        matches!(second, P2PCmd::SendBlockRequest { .. }),
        "Downloader must retry after ciphertext mismatch"
    );

    // MemoryStorage must still be empty.
    assert!(mem.is_empty(), "corrupt chunk must not be stored in MemoryStorage");
}

/// Verify that when two chunks are available, the one known to fewer peers is
/// requested first (rarity weighting).
#[tokio::test(flavor = "multi_thread")]
async fn downloader_schedules_rarer_chunk_first() {
    let secret = Secret::random();
    let folder_id = secret.get_id();
    let peer_a = PeerId::random();
    let peer_b = PeerId::random();

    let plaintext1 = b"chunk one data";
    let plaintext2 = b"chunk two data (more common)";
    let (ct1, cm1, _, _) = make_chunk(plaintext1, &secret);
    let (ct2, cm2, _, _) = make_chunk(plaintext2, &secret);

    let mem = Arc::new(MemoryStorage::with_default_budget());
    let dir = TempDir::new().unwrap();
    let db = open_tmp_db(&dir);

    let (event_tx, _event_rx) = mpsc::channel::<DownloaderEvent>(4);
    let (p2p_tx, mut p2p_rx) = mpsc::channel::<P2PCmd>(64);

    let mut secrets = HashMap::new();
    secrets.insert(folder_id.clone(), secret.clone());

    let dl = spawn_downloader(db, Arc::clone(&mem), None, None, event_tx, p2p_tx, secrets);

    // Register two needed chunks.
    let meta = ObjectMetadata {
        r#type: ObjectType::File as i32,
        path: b"rarity.bin".to_vec(),
        content: Some(Content::StreamRef(ReferenceHash { multihash: vec![0x42] })),
        ..Default::default()
    };
    dl.cmd_tx()
        .send(DownloaderCmd::NeedChunks {
            folder_id: folder_id.clone(),
            meta,
            chunk_mds: vec![(ct1.clone(), cm1), (ct2.clone(), cm2)],
        })
        .await
        .unwrap();

    // ct1 available from only peer_a (rare).
    dl.cmd_tx()
        .send(DownloaderCmd::PeerHasChunk {
            folder_id: folder_id.clone(),
            peer_id: peer_a,
            ct_hash: ct1.clone(),
        })
        .await
        .unwrap();
    // ct2 available from both peers (common).
    dl.cmd_tx()
        .send(DownloaderCmd::PeerHasChunk {
            folder_id: folder_id.clone(),
            peer_id: peer_a,
            ct_hash: ct2.clone(),
        })
        .await
        .unwrap();
    dl.cmd_tx()
        .send(DownloaderCmd::PeerHasChunk {
            folder_id: folder_id.clone(),
            peer_id: peer_b,
            ct_hash: ct2.clone(),
        })
        .await
        .unwrap();

    // Give the scheduler a moment to emit requests.
    sleep(Duration::from_millis(100)).await;

    // Collect all block requests emitted (up to 4 with a short timeout).
    let mut requests: Vec<Vec<u8>> = Vec::new();
    let deadline = Duration::from_millis(500);
    while let Ok(Some(cmd)) = timeout(deadline, p2p_rx.recv()).await {
        if let P2PCmd::SendBlockRequest { ct_hashes, .. } = cmd {
            for ct_hash in ct_hashes {
                requests.push(ct_hash);
            }
        }
    }

    assert!(!requests.is_empty(), "At least one BlockRequest must be emitted");

    // The first request should be for the rarer chunk (ct1).
    assert_eq!(
        requests[0], ct1,
        "Rarer chunk (known to 1 peer) must be requested first"
    );
}
