//! Phase 2 milestone — full end-to-end sync loop integration test (§2.9 milestone).
//!
//! Two in-process nodes share a folder secret.  Node A indexes a set of files;
//! Node B connects and receives the indexed data via the full P2P pipeline:
//!
//!   Bucket A indexes → HaveMeta gossipsub
//!     → Node B sends MetaRequest
//!     → Node A replies MetaReply (with DataStream + ChunkMDs)
//!     → Node B stores DataStream/ChunkMDs, notifies Downloader
//!     → Downloader sends BlockRequest → Node A uploader serves BlockReply
//!     → Downloader decrypts + verifies → AssembleNow
//!     → Bucket B assembles file to disk
//!
//! Step 8 of the roadmap milestone (conflict detection) is tested separately:
//! a file is modified on Node B while Node A sends a new version → a conflict
//! copy is created and neither version is lost.
//!
//! # Test tier
//!
//! Tier 1 — runs with `cargo nextest run` on every commit.  No Docker or WAN
//! required.  Two swarms bind to `127.0.0.1:0`; direct dial replaces mDNS/DHT.

use std::fs;
use std::path::Path;
use std::time::Duration;

use libp2p_identity::Keypair;
use scanner::bucket::{BucketConfig, spawn_bucket};
use scanner::indexer::preset::IndexerPreset;
use scanner::p2p::{FolderConfig, spawn_p2p};
use librevault_core::secret::Secret;
use tempfile::TempDir;
use tokio::time::{sleep, timeout};

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt};
    let _ = fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new("scanner=info")
        }))
        .with_test_writer()
        .try_init();
}

// ── Helpers ───────────────────────────────────────────────────────────────────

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

/// Compare two directories recursively — same relative paths, same content.
fn assert_dirs_equal(a: &Path, b: &Path) {
    let a_files = collect_relative_files(a);
    let b_files = collect_relative_files(b);

    assert_eq!(
        a_files.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>(),
        b_files.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>(),
        "file lists in dirs {:?} and {:?} must match",
        a, b,
    );

    for ((rel, data_a), (_, data_b)) in a_files.iter().zip(b_files.iter()) {
        assert_eq!(
            data_a, data_b,
            "content of {rel} differs between {:?} and {:?}",
            a, b,
        );
    }
}

fn collect_relative_files(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    collect_files_rec(root, root, &mut out);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn collect_files_rec(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        // Skip the .librevault metadata directory.
        if path.file_name().map(|n| n == ".librevault").unwrap_or(false) {
            continue;
        }
        if path.is_file() {
            let rel = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let data = fs::read(&path).unwrap_or_default();
            out.push((rel, data));
        } else if path.is_dir() {
            collect_files_rec(root, &path, out);
        }
    }
}

// ── Main milestone test ───────────────────────────────────────────────────────

/// Phase 2 milestone: two nodes sync a folder end-to-end over loopback.
///
/// Steps 1–7 of the roadmap milestone spec.
#[tokio::test(flavor = "multi_thread")]
async fn two_node_full_sync() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    // Write test files to Node A's folder.
    let files = [
        ("small.txt", b"hello from Node A".as_slice()),
        ("subdir/nested.txt", b"nested file content in subdirectory"),
        ("binary.bin", b"\xDE\xAD\xBE\xEF\xCA\xFE" as &[u8]),
    ];
    for (rel, data) in &files {
        let path = dir_a.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, data).unwrap();
    }

    // Spawn P2P nodes (FolderConfig with meta_store:None — the bucket registers it).
    let node_a = spawn_p2p(
        Keypair::generate_ed25519(),
        vec![FolderConfig { root_path: Default::default(), secret: secret.clone(), meta_store: None, dss: None, chunk_store: None }],
    );
    let node_b = spawn_p2p(
        Keypair::generate_ed25519(),
        vec![FolderConfig { root_path: Default::default(), secret: secret.clone(), meta_store: None, dss: None, chunk_store: None }],
    );

    // Spawn buckets (Speed preset so tests finish quickly).
    let cfg_a = BucketConfig { indexer_preset: IndexerPreset::Speed, ..Default::default() };
    let cfg_b = BucketConfig { indexer_preset: IndexerPreset::Speed, ..Default::default() };

    let bucket_a = spawn_bucket(
        dir_a.path().to_path_buf(),
        cfg_a,
        Some(node_a.cmd_tx()),
        Some(secret.clone()),
    ).await.unwrap();

    let _bucket_b = spawn_bucket(
        dir_b.path().to_path_buf(),
        cfg_b,
        Some(node_b.cmd_tx()),
        Some(secret.clone()),
    ).await.unwrap();

    // Connect the two nodes.
    let addr_a = wait_for_addr(&node_a).await;
    node_b.dial(loopback(addr_a)).await;

    // Wait for mutual authentication.
    timeout(Duration::from_secs(10), async {
        loop {
            let pa = node_a.auth_peers(folder_id.clone()).await;
            let pb = node_b.auth_peers(folder_id.clone()).await;
            if !pa.is_empty() && !pb.is_empty() { break; }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nodes must authenticate within 10s");

    // Trigger a full re-index on Node A.
    bucket_a.reindex_all().await;

    // Wait for Node B's folder to contain the same files as Node A's.
    timeout(Duration::from_secs(30), async {
        loop {
            let b_files = collect_relative_files(dir_b.path());
            let expected_count = files.len();
            if b_files.len() >= expected_count {
                // Quick check: do all expected files exist?
                let all_present = files.iter().all(|(rel, data)| {
                    b_files.iter().any(|(r, d)| {
                        // Normalize path separator for comparison
                        r.replace('\\', "/") == *rel && d == data
                    })
                });
                if all_present { break; }
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("Node B must sync all files within 30s");

    // Final byte-for-byte comparison (excluding .librevault/).
    assert_dirs_equal(dir_a.path(), dir_b.path());
}

/// Phase 2 milestone step 8: conflict detection.
///
/// Both nodes index independent versions of the same file BEFORE connecting.
/// The gossipsub race condition is avoided by connecting only after both sides
/// have established their local snapshots.
///
/// The mtime heuristic fires when remote_mtime (T_A) < local_mtime (T_B):
///   a_version written to A first (T_A), b_version written to B 50ms later (T_B > T_A).
#[tokio::test(flavor = "multi_thread")]
async fn conflict_copy_created_on_concurrent_edit() {
    init_tracing();
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    // Write independent versions; a_version gets the older mtime.
    let a_version = b"node A version (older mtime)";
    fs::write(dir_a.path().join("shared.txt"), a_version).unwrap();

    sleep(Duration::from_millis(50)).await;  // ensure T_B > T_A

    let b_version = b"node B version (newer mtime, longer content)";
    fs::write(dir_b.path().join("shared.txt"), b_version).unwrap();

    // Spawn P2P and buckets — NOT yet connected to each other.
    let node_a = spawn_p2p(
        Keypair::generate_ed25519(),
        vec![FolderConfig { root_path: Default::default(), secret: secret.clone(), meta_store: None, dss: None, chunk_store: None }],
    );
    let node_b = spawn_p2p(
        Keypair::generate_ed25519(),
        vec![FolderConfig { root_path: Default::default(), secret: secret.clone(), meta_store: None, dss: None, chunk_store: None }],
    );

    let cfg = BucketConfig { indexer_preset: IndexerPreset::Speed, ..Default::default() };

    let bucket_a = spawn_bucket(
        dir_a.path().to_path_buf(),
        cfg.clone(),
        Some(node_a.cmd_tx()),
        Some(secret.clone()),
    ).await.unwrap();

    let _bucket_b = spawn_bucket(
        dir_b.path().to_path_buf(),
        cfg,
        Some(node_b.cmd_tx()),
        Some(secret.clone()),
    ).await.unwrap();

    // Index both sides BEFORE connecting so gossipsub doesn't cause cross-contamination.
    bucket_a.reindex_all().await;
    _bucket_b.reindex_all().await;

    // Wait for A's indexer to complete and for B's watcher to pick up its file.
    // The watcher+debounce auto-indexes the file (500ms debounce + indexer time).
    sleep(Duration::from_millis(2500)).await;

    // Now connect the nodes — they will announce their respective versions.
    let addr_a = wait_for_addr(&node_a).await;
    node_b.dial(loopback(addr_a)).await;

    timeout(Duration::from_secs(10), async {
        loop {
            let pa = node_a.auth_peers(folder_id.clone()).await;
            let pb = node_b.auth_peers(folder_id.clone()).await;
            if !pa.is_empty() && !pb.is_empty() { break; }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nodes must authenticate within 10s");

    // Trigger explicit reindex on both to ensure HaveMeta is published post-connection.
    bucket_a.reindex_all().await;
    _bucket_b.reindex_all().await;

    // Wait for a conflict copy to appear in Node B's directory.
    // a_version (T_A < T_B) arrives at B whose local head is b_version (T_B) → Conflict.
    timeout(Duration::from_secs(30), async {
        loop {
            let b_files = collect_relative_files(dir_b.path());
            if b_files.iter().any(|(name, _)| name.contains("conflicted")) { break; }
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("Node B must create a conflict copy within 30s");

    // Both versions must be present — winner in shared.txt, loser in conflict copy.
    let main_content = fs::read(dir_b.path().join("shared.txt")).unwrap_or_default();
    assert!(
        main_content == a_version || main_content == b_version,
        "shared.txt must contain one of the two conflict versions, got {} bytes",
        main_content.len(),
    );
    let b_files = collect_relative_files(dir_b.path());
    let conflict_files: Vec<_> = b_files.iter()
        .filter(|(name, _)| name.contains("conflicted"))
        .collect();
    assert!(!conflict_files.is_empty(), "at least one conflict copy must exist");
    let conflict_content = &conflict_files[0].1;
    assert_ne!(
        &main_content, conflict_content,
        "conflict copy must differ from the winning version"
    );
}
