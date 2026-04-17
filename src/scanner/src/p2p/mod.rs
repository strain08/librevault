//! libp2p swarm setup for Librevault peer discovery and messaging.
//!
//! [`spawn_p2p`] builds a [`Swarm`] with the following behaviours and starts
//! its event loop in a Tokio task:
//!
//! | Behaviour | Purpose |
//! |-----------|---------|
//! | mDNS | LAN peer discovery |
//! | Gossipsub | Pub/sub metadata broadcast |
//! | Identify | Exchange protocol versions and addresses |
//! | Kademlia | WAN DHT peer routing |
//!
//! Transport stack: TCP → Noise XX (mutual auth + encryption) → Yamux
//! (multiplexing).  The node listens on all IPv4 and IPv6 interfaces.
//!
//! # Note
//!
//! Message handling is a stub: events are currently only logged.  Folder-level
//! authentication (HMAC token from the folder [`Secret`](librevault_core::secret::Secret))
//! and the chunk transfer protocol are not yet wired up.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use futures::StreamExt;
use libp2p::{
    gossipsub,
    identify,
    identity::Keypair,
    kad::{self, store::MemoryStore},
    mdns,
    multiaddr::multiaddr,
    noise,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, PeerId, SwarmBuilder,
};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const PROTOCOL_FAMILY: &str = "librevault/1.0.0";

#[derive(NetworkBehaviour)]
struct NodeBehaviour {
    mdns: mdns::tokio::Behaviour,
    gossipsub: gossipsub::Behaviour,
    identify: identify::Behaviour,
    kad: kad::Behaviour<MemoryStore>,
}

impl NodeBehaviour {
    fn new(key: &Keypair) -> Self {
        let public_key = key.public();
        let peer_id = PeerId::from(public_key.clone());

        let gossipsub = {
            let config = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_secs(60))
                .validation_mode(gossipsub::ValidationMode::Strict)
                .build()
                .expect("invalid gossipsub config");
            gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Signed(key.clone()), config)
                .expect("gossipsub initialization failed")
        };

        let mdns = mdns::tokio::Behaviour::new(mdns::Config::default(), peer_id)
            .expect("mDNS initialization failed");

        let identify = identify::Behaviour::new(
            identify::Config::new(PROTOCOL_FAMILY.into(), public_key),
        );

        let kad = {
            let mut config = kad::Config::default();
            config.set_provider_publication_interval(Some(Duration::from_secs(10)));
            kad::Behaviour::with_config(peer_id, MemoryStore::new(peer_id), config)
        };

        Self { mdns, gossipsub, identify, kad }
    }
}

/// Handle to the running P2P task.  The task runs until this is dropped.
pub struct P2PHandle(JoinHandle<()>);

/// Build and start the libp2p swarm.
///
/// `id_keys` is the node's persistent Ed25519 identity from [`IdentityKeeper`](crate::identity::IdentityKeeper).
/// The swarm listens on random TCP ports on both IPv4 and IPv6.
pub fn spawn_p2p(id_keys: Keypair) -> P2PHandle {
    let peer_id = PeerId::from(id_keys.public());
    info!("Local peer id: {:?}", peer_id);

    let mut swarm = SwarmBuilder::with_existing_identity(id_keys)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .expect("TCP transport setup failed")
        .with_behaviour(|key| NodeBehaviour::new(key))
        .expect("NodeBehaviour setup failed")
        .build();

    for addr in [
        multiaddr!(Ip4(Ipv4Addr::UNSPECIFIED), Tcp(0u16)),
        multiaddr!(Ip6(Ipv6Addr::UNSPECIFIED), Tcp(0u16)),
    ] {
        swarm.listen_on(addr).unwrap();
    }

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                event = swarm.select_next_some() => match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        info!("Listening on {address}");
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        info!("Connected to {peer_id}");
                    }
                    SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                        info!("Disconnected from {peer_id}: {cause:?}");
                    }
                    SwarmEvent::IncomingConnectionError { error, .. } => {
                        warn!("Incoming connection error: {error}");
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                        warn!("Outgoing connection error to {peer_id:?}: {error}");
                    }
                    SwarmEvent::Behaviour(event) => {
                        debug!("{event:?}");
                    }
                    other => {
                        debug!("{other:?}");
                    }
                }
            }
        }
    });

    P2PHandle(handle)
}
