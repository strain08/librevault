//! PEX discovery test (§3.8a).
//!
//! A <-> B (connected)
//! C dials B.
//! B should send A's address to C via PEX.
//! C should then automatically dial and connect to A.

use std::time::Duration;
use librevault_core::secret::Secret;
use scanner::folder_engine::FolderCmd;
use scanner::p2p::{FolderConfig, P2PHandle, spawn_p2p, Multiaddr};
use libp2p_identity::Keypair;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

async fn make_node(secret: &Secret) -> P2PHandle {
    let keypair = Keypair::generate_ed25519();
    let p2p = spawn_p2p(keypair);
    let (folder_tx, _rx) = mpsc::channel::<FolderCmd>(8);
    p2p.register_folder(FolderConfig {
        folder_id: secret.get_id(),
        secret: secret.clone(),
        folder_tx,
        dss: None,
        chunk_store: None,
        enc_storage: None,
        meta_store: None,
    }).await;
    p2p
}

async fn get_ipv4_addr(node: &P2PHandle) -> Multiaddr {
    timeout(Duration::from_secs(5), async {
        loop {
            let addrs = node.listen_addrs().await;
            if let Some(addr) = addrs.into_iter().find(|a| a.to_string().starts_with("/ip4/")) {
                // Replace 0.0.0.0 with 127.0.0.1 for dialing
                return addr.to_string().replace("/ip4/0.0.0.0/", "/ip4/127.0.0.1/").parse().unwrap();
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("node did not listen within 5 s")
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pex_discovery() {
    let secret = Secret::random();
    let folder_id = secret.get_id();

    let node_a = make_node(&secret).await;
    let node_b = make_node(&secret).await;
    let node_c = make_node(&secret).await;

    let addr_a = get_ipv4_addr(&node_a).await;
    let addr_b = get_ipv4_addr(&node_b).await;

    // 1. Connect A and B
    node_b.dial(addr_a).await;
    
    // Wait for A and B to authenticate
    timeout(Duration::from_secs(5), async {
        loop {
            let a_peers = node_a.auth_peers(folder_id.clone()).await;
            if !a_peers.is_empty() { break; }
            sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("A and B failed to connect");

    // 2. C dials B
    node_c.dial(addr_b).await;

    // 3. C should discover A via PEX from B and connect to it.
    // We expect C to eventually show both B AND A in its auth_peers.
    let ok = timeout(Duration::from_secs(10), async {
        loop {
            let c_peers = node_c.auth_peers(folder_id.clone()).await;
            if c_peers.len() >= 2 {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
    }).await;

    assert!(ok.is_ok(), "C failed to discover A via PEX within 10s. Peers: {:?}", node_c.auth_peers(folder_id.clone()).await);
    
    let c_peers = node_c.auth_peers(folder_id.clone()).await;
    assert_eq!(c_peers.len(), 2, "Node C should have 2 authenticated peers (A and B)");
}
