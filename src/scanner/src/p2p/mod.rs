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

mod composed_event;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use composed_event::ComposedEvent;
use libp2p::futures::StreamExt;
use libp2p::kad::KademliaConfig;
use libp2p::multiaddr::multiaddr;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    core::upgrade,
    gossipsub::{
        Behaviour as Gossipsub, ConfigBuilder as GossipsubConfigBuilder, MessageAuthenticity,
        ValidationMode,
    },
    identify::{Behaviour as Identify, Config as IdentifyConfig},
    identity::Keypair,
    kad::{store::MemoryStore, Kademlia},
    mdns::{tokio::Behaviour as TokioMdns, Config as MdnsConfig},
    noise,
    swarm::SwarmBuilder,
    tcp::{tokio::Transport as TokioTcpTransport, Config as TcpConfig},
    yamux, Multiaddr, PeerId, Swarm, Transport,
};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const PROTOCOL_FAMILY: &str = "librevault/1.0.0";

#[derive(NetworkBehaviour)]
#[behaviour(out_event = "ComposedEvent")]
/// Composed libp2p [`NetworkBehaviour`] for a Librevault node.
pub(crate) struct NodeBehaviour {
    pub(crate) mdns: TokioMdns,
    pub(crate) gossipsub: Gossipsub,
    pub(crate) identify: Identify,
    pub(crate) kad: Kademlia<MemoryStore>,
}

impl NodeBehaviour {
    fn new(id_keys: Keypair) -> Self {
        let public_key = id_keys.public();
        let peer_id = PeerId::from(public_key.clone());

        let gossipsub = {
            let config = GossipsubConfigBuilder::default()
                .heartbeat_interval(Duration::from_secs(60))
                .validation_mode(ValidationMode::Strict)
                .build()
                .expect("invalid gossipsub config");
            Gossipsub::new(MessageAuthenticity::Signed(id_keys.clone()), config)
                .expect("incorrect gossipsub configuration")
        };

        let mdns =
            TokioMdns::new(MdnsConfig::default(), peer_id).expect("mdns initialization failed");

        let identify = Identify::new(IdentifyConfig::new(PROTOCOL_FAMILY.into(), public_key));

        let kad = {
            let mut config = KademliaConfig::default();
            config.set_provider_publication_interval(Some(Duration::from_secs(10)));
            Kademlia::with_config(peer_id, MemoryStore::new(peer_id), config)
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

    let noise_keys = noise::Keypair::<noise::X25519Spec>::new()
        .into_authentic(&id_keys)
        .expect("Signing libp2p-noise static DH keypair failed.");

    let transport = TokioTcpTransport::new(TcpConfig::default().nodelay(true))
        .upgrade(upgrade::Version::V1)
        .authenticate(noise::NoiseConfig::xx(noise_keys).into_authenticated())
        .multiplex(yamux::YamuxConfig::default())
        .boxed();

    let mut swarm =
        SwarmBuilder::with_tokio_executor(transport, NodeBehaviour::new(id_keys), peer_id).build();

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
                    SwarmEvent::OutgoingConnectionError { peer_id, error } => {
                        warn!("Outgoing connection error to {peer_id:?}: {error}");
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
