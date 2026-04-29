use libp2p::{PeerId, request_response};
use tracing::{info, warn};
use hex;

use librevault_core::proto::FolderHandshake;
use crate::p2p::behaviour::NodeBehaviour;
use crate::p2p::SwarmState;
use crate::p2p::handshake::capabilities_for;
use super::gossip::send_direct_have_meta_to_peer;

// ── Handlers ──────────────────────────────────────────────────────────────────

pub(crate) fn handle_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    event: request_response::Event<FolderHandshake, FolderHandshake>,
) {
    match event {
        request_response::Event::Message {
            peer,
            message: request_response::Message::Request { request, channel, .. },
            ..
        } => {
            on_handshake_request(swarm, state, peer, request, channel);
        }

        request_response::Event::Message {
            peer,
            message: request_response::Message::Response { response, .. },
            ..
        } => {
            on_handshake_response(swarm, state, peer, response);
        }

        request_response::Event::OutboundFailure { peer, error, .. } => {
            warn!("Handshake send failure to {peer}: {error}");
        }

        request_response::Event::InboundFailure { peer, error, .. } => {
            warn!("Handshake receive failure from {peer}: {error}");
        }

        request_response::Event::ResponseSent { .. } => {}
    }
}

pub(crate) fn initiate_handshakes(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    peer_id: PeerId,
) {
    for folder in state.folders.values() {
        let auth_token = match folder
            .secret
            .compute_auth_token(&state.local_peer_id.to_bytes(), &peer_id.to_bytes())
        {
            Ok(t) => t,
            Err(e) => {
                warn!("Cannot compute auth token for folder {:?}: {e:?}", hex::encode(&folder.folder_id));
                continue;
            }
        };
        let hs = FolderHandshake {
            folder_id: folder.folder_id.clone(),
            auth_token,
            // time_trusted and mtime_precise are hardcoded true for the test bench.
            capabilities: capabilities_for(&folder.secret, true, true),
        };

        swarm.behaviour_mut().handshake.send_request(&peer_id, hs);
    }
}

fn on_handshake_request(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    peer: PeerId,
    request: FolderHandshake,
    channel: request_response::ResponseChannel<FolderHandshake>,
) {
    let folder = match state.folders.get_mut(request.folder_id.as_slice()) {
        Some(f) => f,
        None => {
            warn!(
                "Handshake for unknown folder {} from {peer}",
                hex::encode(&request.folder_id)
            );
            return;
        }
    };

    let expected = match folder
        .secret
        .compute_auth_token(&peer.to_bytes(), &state.local_peer_id.to_bytes())
    {
        Ok(t) => t,
        Err(e) => {
            warn!("Cannot verify auth token: {e:?}");
            return;
        }
    };

    if expected != request.auth_token {
        warn!("Handshake auth failure from {peer} for folder {}", hex::encode(&request.folder_id));
        return;
    }

    let reply_token = match folder
        .secret
        .compute_auth_token(&state.local_peer_id.to_bytes(), &peer.to_bytes())
    {
        Ok(t) => t,
        Err(e) => {
            warn!("Cannot compute reply token: {e:?}");
            return;
        }
    };

    let reply = FolderHandshake {
        folder_id: request.folder_id.clone(),
        auth_token: reply_token,
        capabilities: capabilities_for(&folder.secret, true, true),
    };

    if swarm.behaviour_mut().handshake.send_response(channel, reply).is_err() {
        warn!("Failed to send handshake reply to {peer}");
        return;
    }

    folder.peer_caps.insert(peer, request.capabilities);
    folder.authenticated_peers.insert(peer);
    folder.peer_choke.entry(peer).or_default();
    info!(
        "Peer {peer} admitted to folder {} (responder) caps={:#x}",
        hex::encode(&request.folder_id),
        request.capabilities
    );

    send_direct_have_meta_to_peer(swarm, state, &request.folder_id, &peer);
}

fn on_handshake_response(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    peer: PeerId,
    response: FolderHandshake,
) {
    let folder = match state.folders.get_mut(response.folder_id.as_slice()) {
        Some(f) => f,
        None => {
            warn!("Handshake reply for unknown folder from {peer}");
            return;
        }
    };

    let expected = match folder
        .secret
        .compute_auth_token(&peer.to_bytes(), &state.local_peer_id.to_bytes())
    {
        Ok(t) => t,
        Err(e) => {
            warn!("Cannot verify reply token: {e:?}");
            return;
        }
    };

    if expected != response.auth_token {
        warn!("Handshake reply auth failure from {peer}");
        return;
    }

    let folder_id = response.folder_id.clone();
    folder.peer_caps.insert(peer, response.capabilities);
    folder.authenticated_peers.insert(peer);
    folder.peer_choke.entry(peer).or_default();
    info!(
        "Peer {peer} admitted to folder {} (initiator) caps={:#x}",
        hex::encode(&folder_id),
        response.capabilities
    );

    send_direct_have_meta_to_peer(swarm, state, &folder_id, &peer);
}
