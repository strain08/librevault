//! Two-node in-process handshake test (Tier 1, §0.5).
//!
//! Both nodes share the same folder secret. Node B dials node A on loopback.
//! After the Noise connection and folder handshake complete, both should have
//! each other in their authenticated peer-set for that folder.

use std::time::Duration;

use librevault_core::secret::Secret;
use scanner::p2p::{FolderConfig, P2PHandle, spawn_p2p};
use scanner::folder_engine::FolderCmd;
use libp2p_identity::Keypair;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

async fn make_node(secret: &Secret) -> P2PHandle {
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

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_complete_handshake() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let node_a = make_node(&secret).await;
    let node_b = make_node(&secret).await;

    // Wait until node_a has at least one IPv4 listen address.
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

    // Replace 0.0.0.0 with 127.0.0.1 for the dial target.
    let dial_addr: libp2p::Multiaddr = addr_a
        .to_string()
        .replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/")
        .parse()
        .expect("invalid multiaddr");

    node_b.dial(dial_addr).await;

    // Poll until both nodes show the other as authenticated, up to 10 s.
    let ok = timeout(Duration::from_secs(10), async {
        loop {
            let a_peers = node_a.auth_peers(folder_id.clone()).await;
            let b_peers = node_b.auth_peers(folder_id.clone()).await;
            if !a_peers.is_empty() && !b_peers.is_empty() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;

    assert!(ok.is_ok(), "handshake did not complete within 10 s");

    let a_peers = node_a.auth_peers(folder_id.clone()).await;
    let b_peers = node_b.auth_peers(folder_id.clone()).await;

    assert_eq!(a_peers.len(), 1, "node_a should have 1 authenticated peer");
    assert_eq!(b_peers.len(), 1, "node_b should have 1 authenticated peer");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_secret_is_rejected() {
    let secret_a = Secret::random();
    let secret_b = Secret::random(); // different secret
    let folder_id_a = secret_a.get_id();

    let node_a = make_node(&secret_a).await;
    let node_b = make_node(&secret_b).await;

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

    // Wait enough time for the handshake to have been attempted.
    sleep(Duration::from_secs(2)).await;

    // Neither node should have authenticated the other.
    let a_peers = node_a.auth_peers(folder_id_a.clone()).await;
    let b_peers = node_b.auth_peers(secret_b.get_id()).await;

    assert!(a_peers.is_empty(), "node_a should not have authenticated node_b (wrong secret)");
    assert!(b_peers.is_empty(), "node_b should not have authenticated node_a (wrong secret)");
}
