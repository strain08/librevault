use std::time::Duration;

use libp2p::{
    gossipsub,
    identify,
    identity::Keypair,
    mdns,
    request_response,
    swarm::NetworkBehaviour,
    PeerId,
};

use super::handshake::{HandshakeCodec, HANDSHAKE_PROTOCOL};
use super::sync_codec::{SyncCodec, SYNC_PROTOCOL};
use super::pex_codec::{PexCodec, PEX_PROTOCOL};
use super::PROTOCOL_FAMILY;

#[derive(NetworkBehaviour)]
pub(crate) struct NodeBehaviour {
    pub mdns: mdns::tokio::Behaviour,
    pub gossipsub: gossipsub::Behaviour,
    pub identify: identify::Behaviour,
    pub handshake: request_response::Behaviour<HandshakeCodec>,
    pub sync: request_response::Behaviour<SyncCodec>,
    pub pex: request_response::Behaviour<PexCodec>,
}

impl NodeBehaviour {
    pub fn new(key: &Keypair) -> Self {
        let public_key = key.public();
        let peer_id = PeerId::from(public_key.clone());

        let gossipsub = {
            let config = gossipsub::ConfigBuilder::default()
                .heartbeat_interval(Duration::from_secs(1))
                .validation_mode(gossipsub::ValidationMode::Strict)
                // Small-network settings: work correctly with as few as 2 peers.
                .mesh_n(2)
                .mesh_n_low(1)
                .mesh_n_high(4)
                .mesh_outbound_min(0)   // allow inbound-only connections in the mesh
                .flood_publish(true)    // always deliver to all subscribed peers, not just mesh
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

        let handshake = request_response::Behaviour::<HandshakeCodec>::new(
            [(HANDSHAKE_PROTOCOL.to_string(), request_response::ProtocolSupport::Full)],
            request_response::Config::default(),
        );

        let sync = request_response::Behaviour::<SyncCodec>::new(
            [(SYNC_PROTOCOL.to_string(), request_response::ProtocolSupport::Full)],
            request_response::Config::default(),
        );

        let pex = request_response::Behaviour::<PexCodec>::new(
            [(PEX_PROTOCOL.to_string(), request_response::ProtocolSupport::Full)],
            request_response::Config::default(),
        );

        Self { mdns, gossipsub, identify, handshake, sync, pex }
    }
}
