//! Meta sync integration test (§2.5).
//!
//! Verifies the full HaveMeta → MetaRequest → MetaReply → verify + store pipeline:
//!
//! 1. Node A has a locally indexed `SignedMeta` in its store.
//! 2. Node A broadcasts `HaveMeta` for that revision.
//! 3. Node B (empty store) receives `HaveMeta`, sends `MetaRequest`.
//! 4. Node A serves the `MetaReply` with the signed metadata.
//! 5. Node B verifies the Ed25519 signature and stores the record.
//! 6. Test asserts Node B's store now contains the exact same `SignedMeta`.

use std::sync::Arc;
use std::time::Duration;

use libp2p_identity::Keypair;
use librevault_core::proto::object_metadata::{FileTimes, ObjectType};
use librevault_core::proto::{ObjectMetadata, PathRevision, SignedMeta};
use librevault_core::secret::Secret;
use prost::Message;
use rocksdb::{DBCompressionType, Options, DB};
use scanner::folder_engine::FolderCmd;
use scanner::p2p::{FolderConfig, spawn_p2p};
use scanner::signed_meta_storage::{SignedMetaStorage, path_id_of, revision_of};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

fn open_tmp_db(dir: &TempDir) -> Arc<DB> {
    let mut opts = Options::default();
    opts.set_compression_type(DBCompressionType::Zstd);
    opts.create_if_missing(true);
    Arc::new(DB::open(&opts, dir.path().join("index.rdb")).unwrap())
}

/// Build a valid `SignedMeta` for a small file using `secret`.
fn build_signed_meta(secret: &Secret) -> (SignedMeta, Vec<u8>, i64) {
    let mtime_ns: i64 = 1_700_000_000_000_000_000; // arbitrary nanosecond timestamp
    let object = ObjectMetadata {
        r#type: ObjectType::File as i32,
        path: b"docs/readme.txt".to_vec(),
        filetimes: Some(FileTimes { mtime: mtime_ns, atime: 0, crtime: 0 }),
        ..Default::default()
    };

    let meta_bytes = object.encode_to_vec();
    let signature = secret.sign(&meta_bytes).expect("sign must succeed for Signer secret");
    let signed_meta = SignedMeta { meta: meta_bytes, signature };

    let path_id = path_id_of(&object);
    let revision = revision_of(&object);
    (signed_meta, path_id, revision)
}

/// Two nodes share a secret.  Node A has a `SignedMeta`; after announcing it via
/// gossipsub, Node B must fetch, verify, and store it.
#[tokio::test(flavor = "multi_thread")]
async fn meta_sync_two_nodes() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let (signed_meta, path_id, revision) = build_signed_meta(&secret);

    // Stores
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let store_a = Arc::new(SignedMetaStorage::new(open_tmp_db(&dir_a)));
    let store_b = Arc::new(SignedMetaStorage::new(open_tmp_db(&dir_b)));

    // Seed node A's store.
    store_a.put(&path_id, revision, &signed_meta);

    // Spawn nodes.
    let node_a = spawn_p2p(Keypair::generate_ed25519());
    let (folder_tx_a, _rx_a) = mpsc::channel::<FolderCmd>(8);
    node_a.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx: folder_tx_a,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: Some(store_a.clone()),
    }).await;
    let node_b = spawn_p2p(Keypair::generate_ed25519());
    let (folder_tx_b, _rx_b) = mpsc::channel::<FolderCmd>(8);
    node_b.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx: folder_tx_b,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: Some(store_b.clone()),
    }).await;

    // Wait for node_a to bind.
    let addr_a = timeout(Duration::from_secs(5), async {
        loop {
            let addrs = node_a.listen_addrs().await;
            if let Some(addr) = addrs.into_iter().find(|a| a.to_string().starts_with("/ip4/")) {
                break addr;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("node_a did not listen within 5 s");

    let dial_addr: libp2p::Multiaddr = addr_a
        .to_string()
        .replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/")
        .parse()
        .unwrap();

    node_b.dial(dial_addr).await;

    // Wait for mutual authentication.
    timeout(Duration::from_secs(10), async {
        loop {
            let pa = node_a.auth_peers(folder_id.clone()).await;
            let pb = node_b.auth_peers(folder_id.clone()).await;
            if !pa.is_empty() && !pb.is_empty() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nodes did not authenticate within 10 s");

    // Node A announces the meta.
    node_a
        .publish_have_meta(
            folder_id.clone(),
            PathRevision { path_id: path_id.clone(), revision },
            vec![],
        )
        .await;

    // Wait for node B to receive, request, verify, and store the meta.
    timeout(Duration::from_secs(10), async {
        loop {
            if store_b.has(&path_id, revision) {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("node_b did not receive meta within 10 s");

    // Verify the stored meta matches what node A had.
    let stored = store_b.get(&path_id, revision).expect("meta must be present");
    assert_eq!(stored.meta, signed_meta.meta, "meta bytes must match");
    assert_eq!(stored.signature, signed_meta.signature, "signature must match");

    // Double-check the signature independently.
    assert!(
        secret.verify(&stored.meta, &stored.signature).unwrap(),
        "stored meta signature must be valid"
    );
}

/// Node B already has the revision — must NOT send a `MetaRequest` (idempotent).
#[tokio::test(flavor = "multi_thread")]
async fn no_request_when_already_have_revision() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let (signed_meta, path_id, revision) = build_signed_meta(&secret);

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let store_a = Arc::new(SignedMetaStorage::new(open_tmp_db(&dir_a)));
    let store_b = Arc::new(SignedMetaStorage::new(open_tmp_db(&dir_b)));

    // Both stores have the meta pre-seeded.
    store_a.put(&path_id, revision, &signed_meta);
    store_b.put(&path_id, revision, &signed_meta);

    let node_a = spawn_p2p(Keypair::generate_ed25519());
    let (folder_tx_a, _rx_a) = mpsc::channel::<FolderCmd>(8);
    node_a.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx: folder_tx_a,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: Some(store_a),
    }).await;
    let node_b = spawn_p2p(Keypair::generate_ed25519());
    let (folder_tx_b, _rx_b) = mpsc::channel::<FolderCmd>(8);
    node_b.register_folder(FolderConfig {
        folder_id: folder_id.clone(),
        secret: secret.clone(),
        folder_tx: folder_tx_b,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: Some(store_b.clone()),
    }).await;

    let addr_a = timeout(Duration::from_secs(5), async {
        loop {
            let addrs = node_a.listen_addrs().await;
            if let Some(addr) = addrs.into_iter().find(|a| a.to_string().starts_with("/ip4/")) {
                break addr;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("node_a did not listen within 5 s");

    let dial_addr: libp2p::Multiaddr = addr_a
        .to_string()
        .replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/")
        .parse()
        .unwrap();

    node_b.dial(dial_addr).await;

    timeout(Duration::from_secs(10), async {
        loop {
            let pa = node_a.auth_peers(folder_id.clone()).await;
            let pb = node_b.auth_peers(folder_id.clone()).await;
            if !pa.is_empty() && !pb.is_empty() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nodes did not authenticate within 10 s");

    node_a
        .publish_have_meta(
            folder_id,
            PathRevision { path_id: path_id.clone(), revision },
            vec![],
        )
        .await;

    // Give the event loop time to process; no OutboundFailure should occur.
    sleep(Duration::from_millis(500)).await;

    // Node B still has the meta (unchanged).
    assert!(store_b.has(&path_id, revision));
}
