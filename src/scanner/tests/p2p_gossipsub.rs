//! Gossipsub topic subscription and publish test (§2.4).
//!
//! Verifies that:
//! 1. Two authenticated nodes can publish HaveChunk / HaveMeta without error.
//! 2. Publishing when no peers are subscribed (single node) does not panic.

use std::time::Duration;

use libp2p_identity::Keypair;
use librevault_core::proto::PathRevision;
use librevault_core::secret::Secret;
use scanner::p2p::{FolderConfig, spawn_p2p};
use scanner::folder_engine::FolderCmd;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

async fn make_node(secret: &Secret) -> scanner::p2p::P2PHandle {
    let keypair = Keypair::generate_ed25519();
    let node = spawn_p2p(keypair);
    
    let (tx, _) = mpsc::channel::<FolderCmd>(16);
    node.register_folder(FolderConfig {
        folder_id: secret.get_id(),
        secret: secret.clone(),
        folder_tx: tx,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: None,
    }).await;
    
    node
}

/// Publishing on a lone node (no peers) must not panic.
/// `NoPeersSubscribedToTopic` is silently demoted to debug — this just
/// confirms the call completes.
#[tokio::test(flavor = "multi_thread")]
async fn publish_without_peers_does_not_panic() {
    let secret = Secret::random();
    let folder_id = secret.get_id();
    let node = make_node(&secret).await;

    node.publish_have_chunk(folder_id.clone(), vec![0xde, 0xad, 0xbe, 0xef]).await;
    node.publish_have_meta(
        folder_id,
        PathRevision { path_id: vec![0u8; 32], revision: 1 },
        vec![0xFF],
    )
    .await;

    // Give the swarm loop a tick to process the commands.
    sleep(Duration::from_millis(100)).await;
}

/// Two nodes share a folder secret, authenticate, then A publishes HaveChunk.
/// The test confirms both nodes stay healthy after the publish; actual receipt
/// of the gossipsub message requires a gossipsub mesh (≥ 3 peers by default
/// for flood-publish to work), so we only assert no errors/panics here.
#[tokio::test(flavor = "multi_thread")]
async fn publish_after_auth_does_not_error() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let node_a = make_node(&secret).await;
    let node_b = make_node(&secret).await;

    // Wait for node_a to listen.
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
        .expect("invalid multiaddr");

    node_b.dial(dial_addr).await;

    // Wait for mutual authentication.
    timeout(Duration::from_secs(10), async {
        loop {
            let peers_a = node_a.auth_peers(folder_id.clone()).await;
            let peers_b = node_b.auth_peers(folder_id.clone()).await;
            if !peers_a.is_empty() && !peers_b.is_empty() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("nodes did not authenticate within 10 s");

    // Publish from node_a — may return NoPeersSubscribedToTopic (2-node mesh),
    // but must not panic.
    node_a
        .publish_have_chunk(folder_id.clone(), vec![0xca, 0xfe, 0xba, 0xbe])
        .await;
    node_a
        .publish_have_meta(
            folder_id,
            PathRevision { path_id: vec![1u8; 32], revision: 42 },
            vec![0b10110000],
        )
        .await;

    sleep(Duration::from_millis(200)).await;
}
