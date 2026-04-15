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
use tracing::{info, warn};

const PROTOCOL_FAMILY: &str = "meshlan/1.0.0";

#[derive(NetworkBehaviour)]
#[behaviour(out_event = "ComposedEvent")]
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

pub struct P2PHandle(JoinHandle<()>);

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
                event = swarm.select_next_some() => {
                    warn!("{event:?}");
                }
            }
        }
    });

    P2PHandle(handle)
}
