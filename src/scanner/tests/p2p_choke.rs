//! §2.9 Choke / unchoke / interest tests.
//!
//! Two test layers:
//!
//! - **Downloader unit tests** (no P2P stack) — inject `DownloaderCmd` directly to
//!   verify `PeerChoked` / `PeerUnchoked` behaviour inside the scheduler.
//!
//! - **P2P integration tests** (live two-node swarm) — verify the wire signals
//!   are sent and received correctly and that the Downloader channel is notified.
//!
//! Test inventory:
//!
//! - `downloader_choke_requeues_inflight` — after a chunk goes InFlight to peer A,
//!   `PeerChoked` moves it back to Needed and a new `SendBlockRequest` is issued
//!   to peer B (which announces the same chunk).
//!
//! - `downloader_unchoke_resumes_blocked_chunk` — when only a choked peer has the
//!   chunk, no request is sent; after `PeerUnchoked` the request fires.
//!
//! - `choke_signal_propagates_to_downloader` — Node A sends `ChokePeer` toward
//!   Node B; Node B's registered Downloader channel receives `PeerChoked`.
//!
//! - `unchoke_signal_propagates_to_downloader` — Node A chokes then unchokes
//!   Node B; the Downloader channel receives `PeerChoked` then `PeerUnchoked`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use libp2p::PeerId;
use libp2p_identity::Keypair;
use librevault_core::indexer::chunk_metadata::ChunkMetadataIndexer;
use librevault_core::proto::object_metadata::{Content, ObjectType};
use librevault_core::proto::{ChunkMetadata, ObjectMetadata, ReferenceHash};
use librevault_core::secret::Secret;
use rocksdb::{DBCompressionType, Options, DB};
use scanner::chunkstorage::memory::MemoryStorage;
use scanner::downloader::{DownloaderCmd, spawn_downloader, DownloaderEvent};
use scanner::folder_engine::FolderCmd;
use scanner::p2p::{FolderConfig, P2PCmd, spawn_p2p};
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

fn make_chunk(plaintext: &[u8], secret: &Secret) -> (Vec<u8>, ChunkMetadata) {
    let key = secret.get_symmetric_key().expect("symmetric key");
    let cm = ChunkMetadata::compute_from_buf(plaintext, key, 0);
    let ct_hash = cm.chunk.as_ref().expect("chunk must be set").multihash.clone();
    (ct_hash, cm)
}

fn make_meta(ct_hash_stream: Vec<u8>) -> ObjectMetadata {
    ObjectMetadata {
        r#type: ObjectType::File as i32,
        path: b"choke_test.bin".to_vec(),
        content: Some(Content::StreamRef(ReferenceHash { multihash: ct_hash_stream })),
        ..Default::default()
    }
}

/// Wait until `node.listen_addrs()` returns a loopback-reachable address.
async fn wait_for_addr(node: &scanner::p2p::P2PHandle) -> libp2p::Multiaddr {
    timeout(Duration::from_secs(5), async {
        loop {
            let addrs = node.listen_addrs().await;
            if let Some(addr) = addrs.into_iter().find(|a| a.to_string().starts_with("/ip4/")) {
                break addr;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("node must bind within 5s")
}

fn loopback(addr: libp2p::Multiaddr) -> libp2p::Multiaddr {
    addr.to_string()
        .replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/")
        .parse()
        .expect("invalid multiaddr")
}

// ── Downloader unit tests ─────────────────────────────────────────────────────

/// `PeerChoked` while a block is in-flight moves it back to Needed and a new
/// request fires to a second peer that announces the same chunk.
#[tokio::test(flavor = "multi_thread")]
async fn downloader_choke_requeues_inflight() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let (ct_hash, cm) = make_chunk(b"choke requeue test chunk data 1234", &secret);
    let meta = make_meta(ct_hash.clone());

    let dir = TempDir::new().unwrap();
    let mem = Arc::new(MemoryStorage::with_default_budget());
    let (event_tx, _event_rx) = mpsc::channel::<DownloaderEvent>(16);
    let (p2p_tx, mut p2p_rx) = mpsc::channel::<P2PCmd>(64);

    let mut secrets = HashMap::new();
    secrets.insert(folder_id.clone(), secret);
    let dl = spawn_downloader(open_tmp_db(&dir), mem, None, None, event_tx, p2p_tx, secrets);

    let peer_a = PeerId::random();
    let peer_b = PeerId::random();

    // Register need.
    dl.cmd_tx().send(DownloaderCmd::NeedChunks {
        folder_id: folder_id.clone(),
        meta,
        chunk_mds: vec![(ct_hash.clone(), cm)],
    }).await.unwrap();

    // Peer A announces the chunk → SendBlockRequest to A.
    dl.cmd_tx().send(DownloaderCmd::PeerHasChunk {
        folder_id: folder_id.clone(),
        peer_id: peer_a,
        ct_hash: ct_hash.clone(),
    }).await.unwrap();

    let first_req = timeout(Duration::from_secs(3), p2p_rx.recv())
        .await.expect("first SendBlockRequest must arrive").unwrap();
    match &first_req {
        P2PCmd::SendBlockRequest { peer_id, ct_hashes: rct, .. } => {
            assert_eq!(*peer_id, peer_a, "first request must go to peer A");
            assert_eq!(rct[0], ct_hash);
        }
        _ => panic!("Expected SendBlockRequest, got something else"),
    }

    // Now peer A chokes us — in-flight chunk re-queued, schedule_next fires.
    dl.cmd_tx().send(DownloaderCmd::PeerChoked { peer_id: peer_a }).await.unwrap();

    // Peer B announces the same chunk → schedule_next should send to B.
    dl.cmd_tx().send(DownloaderCmd::PeerHasChunk {
        folder_id: folder_id.clone(),
        peer_id: peer_b,
        ct_hash: ct_hash.clone(),
    }).await.unwrap();

    // Drain any stray BlockFailed / extra messages; we want the BlockRequest to B.
    let second_req = timeout(Duration::from_secs(3), async {
        loop {
            let cmd = p2p_rx.recv().await.expect("p2p channel must not close");
            if let P2PCmd::SendBlockRequest { peer_id, .. } = &cmd {
                if *peer_id == peer_b {
                    break cmd;
                }
                // Might still see a leftover request to peer_a before choke is processed;
                // keep draining.
            }
        }
    })
    .await
    .expect("second SendBlockRequest (to peer B) must arrive within 3s");

    match second_req {
        P2PCmd::SendBlockRequest { peer_id, ct_hashes: rct, .. } => {
            assert_eq!(peer_id, peer_b, "second request must go to peer B");
            assert_eq!(rct[0], ct_hash);
        }
        _ => unreachable!(),
    }
}

/// When the only peer holding a chunk is choked, no request is sent.  After
/// `PeerUnchoked` the chunk is scheduled and `SendBlockRequest` fires.
#[tokio::test(flavor = "multi_thread")]
async fn downloader_unchoke_resumes_blocked_chunk() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let (ct_hash, cm) = make_chunk(b"unchoke resume test chunk content5678", &secret);
    let meta = make_meta(ct_hash.clone());

    let dir = TempDir::new().unwrap();
    let mem = Arc::new(MemoryStorage::with_default_budget());
    let (event_tx, _event_rx) = mpsc::channel::<DownloaderEvent>(16);
    let (p2p_tx, mut p2p_rx) = mpsc::channel::<P2PCmd>(64);

    let mut secrets = HashMap::new();
    secrets.insert(folder_id.clone(), secret);
    let dl = spawn_downloader(open_tmp_db(&dir), mem, None, None, event_tx, p2p_tx, secrets);

    let peer_a = PeerId::random();

    // Register need.
    dl.cmd_tx().send(DownloaderCmd::NeedChunks {
        folder_id: folder_id.clone(),
        meta,
        chunk_mds: vec![(ct_hash.clone(), cm)],
    }).await.unwrap();

    // Pre-choke peer A before announcing the chunk.
    dl.cmd_tx().send(DownloaderCmd::PeerChoked { peer_id: peer_a }).await.unwrap();

    // Peer A announces chunk — but is choked, so no request should fire.
    dl.cmd_tx().send(DownloaderCmd::PeerHasChunk {
        folder_id: folder_id.clone(),
        peer_id: peer_a,
        ct_hash: ct_hash.clone(),
    }).await.unwrap();

    // Short wait — no SendBlockRequest should arrive.
    let nothing = timeout(Duration::from_millis(200), p2p_rx.recv()).await;
    assert!(
        nothing.is_err(),
        "no SendBlockRequest must be sent while peer A is choked"
    );

    // Unchoke peer A → schedule_next fires → request goes out.
    dl.cmd_tx().send(DownloaderCmd::PeerUnchoked { peer_id: peer_a }).await.unwrap();

    let req = timeout(Duration::from_secs(3), p2p_rx.recv())
        .await.expect("SendBlockRequest must arrive after unchoke").unwrap();
    match req {
        P2PCmd::SendBlockRequest { peer_id, ct_hashes: rct, .. } => {
            assert_eq!(peer_id, peer_a, "request must go to now-unchoked peer A");
            assert_eq!(rct[0], ct_hash);
        }
        _ => panic!("Expected SendBlockRequest"),
    }
}

// ── P2P integration tests ─────────────────────────────────────────────────────

/// Node A sends `ChokePeer` targeting Node B; Node B's registered Downloader
/// channel must receive `PeerChoked` identifying Node A's PeerId.
#[tokio::test(flavor = "multi_thread")]
async fn choke_signal_propagates_to_downloader() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let node_a = spawn_p2p(Keypair::generate_ed25519());
    let node_b = spawn_p2p(Keypair::generate_ed25519());

    // Both nodes must register the folder for the handshake to succeed.
    let (folder_tx_a, _rx_a) = mpsc::channel::<FolderCmd>(8);
    node_a.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx: folder_tx_a,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: None,
    }).await;

    // Register a mock folder on Node B so choke signals are forwarded.
    let (folder_tx, mut folder_rx) = mpsc::channel::<FolderCmd>(16);
    node_b.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: None,
    }).await;

    // Connect and authenticate.
    let addr_a = wait_for_addr(&node_a).await;
    node_b.dial(loopback(addr_a)).await;

    let node_a_peer_id = timeout(Duration::from_secs(10), async {
        loop {
            let peers = node_b.auth_peers(folder_id.clone()).await;
            if let Some(p) = peers.into_iter().next() { break p; }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await.expect("nodes must authenticate within 10s");

    // Also wait for Node A to see Node B (required so choke command finds the peer).
    let node_b_peer_id = timeout(Duration::from_secs(5), async {
        loop {
            let peers = node_a.auth_peers(folder_id.clone()).await;
            if let Some(p) = peers.into_iter().next() { break p; }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await.expect("Node A must see Node B within 5s");

    // Node A chokes Node B.
    node_a.choke_peer(folder_id.clone(), node_b_peer_id).await;

    // Node B's folder must receive PeerChoked with Node A's PeerId.
    let cmd = timeout(Duration::from_secs(5), folder_rx.recv())
        .await.expect("PeerChoked must arrive within 5s")
        .expect("folder channel must not close");

    match cmd {
        FolderCmd::PeerChoked { peer } => {
            assert_eq!(
                peer, node_a_peer_id,
                "PeerChoked must carry Node A's PeerId"
            );
        }
        _other => panic!("Expected PeerChoked, got a different FolderCmd"),
    }
}

/// Node A chokes then unchokes Node B; the Folder channel receives
/// `PeerChoked` followed by `PeerUnchoked`, both carrying Node A's PeerId.
#[tokio::test(flavor = "multi_thread")]
async fn unchoke_signal_propagates_to_downloader() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let node_a = spawn_p2p(Keypair::generate_ed25519());
    let node_b = spawn_p2p(Keypair::generate_ed25519());

    let (folder_tx_a, _rx_a) = mpsc::channel::<FolderCmd>(8);
    node_a.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx: folder_tx_a,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: None,
    }).await;

    let (folder_tx, mut folder_rx) = mpsc::channel::<FolderCmd>(16);
    node_b.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: None,
    }).await;

    let addr_a = wait_for_addr(&node_a).await;
    node_b.dial(loopback(addr_a)).await;

    let node_a_peer_id = timeout(Duration::from_secs(10), async {
        loop {
            let peers = node_b.auth_peers(folder_id.clone()).await;
            if let Some(p) = peers.into_iter().next() { break p; }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await.expect("nodes must authenticate within 10s");

    let node_b_peer_id = timeout(Duration::from_secs(5), async {
        loop {
            let peers = node_a.auth_peers(folder_id.clone()).await;
            if let Some(p) = peers.into_iter().next() { break p; }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await.expect("Node A must see Node B within 5s");

    // Choke.
    node_a.choke_peer(folder_id.clone(), node_b_peer_id.clone()).await;

    let choke_cmd = timeout(Duration::from_secs(5), folder_rx.recv())
        .await.expect("PeerChoked must arrive").unwrap();
    assert!(
        matches!(choke_cmd, FolderCmd::PeerChoked { peer } if peer == node_a_peer_id),
        "first command must be PeerChoked from Node A"
    );

    // Unchoke.
    node_a.unchoke_peer(folder_id.clone(), node_b_peer_id).await;

    let unchoke_cmd = timeout(Duration::from_secs(5), folder_rx.recv())
        .await.expect("PeerUnchoked must arrive").unwrap();
    assert!(
        matches!(unchoke_cmd, FolderCmd::PeerUnchoked { peer } if peer == node_a_peer_id),
        "second command must be PeerUnchoked from Node A"
    );
}
