use libp2p::{PeerId, request_response, swarm::dial_opts::{DialOpts, PeerCondition}};
use tracing::{debug, info, warn};

use crate::p2p::behaviour::NodeBehaviour;
use crate::p2p::SwarmState;
use crate::p2p::pex_codec::{PexRequest, PexReply};
use crate::p2p::peer_book::lan_first;

// ── Handlers ──────────────────────────────────────────────────────────────────

pub(crate) fn handle_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    event: request_response::Event<PexRequest, PexReply>,
) {
    match event {
        request_response::Event::Message {
            peer,
            message: request_response::Message::Request { channel, .. },
            ..
        } => {
            on_pex_request(swarm, state, peer, channel);
        }

        request_response::Event::Message {
            peer,
            message: request_response::Message::Response { response, .. },
            ..
        } => {
            on_pex_reply(swarm, state, peer, response);
        }

        request_response::Event::OutboundFailure { peer, error, .. } => {
            warn!("PEX request failure to {peer}: {error}");
        }

        request_response::Event::InboundFailure { peer, error, .. } => {
            warn!("PEX inbound failure from {peer}: {error}");
        }

        request_response::Event::ResponseSent { .. } => {}
    }
}

fn on_pex_request(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    peer: PeerId,
    channel: request_response::ResponseChannel<PexReply>,
) {
    debug!("PEX: sending peer list to {peer}");
    let reply = PexReply {
        peers: state.peer_book.all_peers(),
    };
    let _ = swarm.behaviour_mut().pex.send_response(channel, reply);
}

fn on_pex_reply(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    peer: PeerId,
    response: PexReply,
) {
    info!("PEX: received {} peers from {peer}", response.peers.len());
    for (peer_id, addrs) in response.peers {
        if peer_id == state.local_peer_id {
            continue;
        }
        state.peer_book.merge(peer_id, addrs.clone());
        if !swarm.is_connected(&peer_id) {
            let sorted_addrs = lan_first(&addrs);
            info!("PEX: dialing discovered peer {peer_id} with {} addresses", sorted_addrs.len());
            let opts = DialOpts::peer_id(peer_id)
                .addresses(sorted_addrs)
                .condition(PeerCondition::Disconnected)
                .build();
            let _ = swarm.dial(opts);
        }
    }
}
