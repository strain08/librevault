use libp2p::{gossipsub, PeerId};
use prost::Message;
use tracing::{debug, info, warn};
use hex;

use librevault_core::proto::{
    pub_sub_message, HaveMeta, HaveChunk, PubSubMessage, SyncRequest, sync_request, MetaRequest, PathRevision
};
use librevault_core::secret::Secret;

use crate::p2p::behaviour::NodeBehaviour;
use crate::p2p::SwarmState;
use crate::downloader::DownloaderCmd;

// ── Gossipsub topic helpers ───────────────────────────────────────────────────

pub fn have_meta_topic(secret: &Secret) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(
        secret.derive_gossip_topic("have_meta").expect("have_meta topic derivation"),
    )
}

pub fn have_chunk_topic(secret: &Secret) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(
        secret.derive_gossip_topic("have_chunk").expect("have_chunk topic derivation"),
    )
}

// ── Handlers ──────────────────────────────────────────────────────────────────

pub(crate) fn handle_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    event: gossipsub::Event,
) {
    match event {
        gossipsub::Event::Message { propagation_source, message, .. } => {
            on_message(swarm, state, propagation_source, message);
        }
        gossipsub::Event::Subscribed { peer_id, topic } => {
            debug!("Peer {peer_id} subscribed to {topic}");
            if let Some(folder_id) = state.topic_index.get(&topic) {
                let fs = match state.folders.get(folder_id) {
                    Some(f) => f,
                    None => return,
                };
                if topic == fs.have_meta_topic {
                    debug!("Peer {peer_id} subscribed to HaveMeta topic for folder {} — re-announcing all meta", hex::encode(folder_id));
                    announce_all_known_meta(swarm, state, folder_id);
                }
            }
        }
        gossipsub::Event::Unsubscribed { peer_id, topic } => {
            debug!("Peer {peer_id} unsubscribed from {topic}");
        }
        gossipsub::Event::GossipsubNotSupported { peer_id } => {
            debug!("Peer {peer_id} does not support gossipsub");
        }
        gossipsub::Event::SlowPeer { peer_id, .. } => {
            debug!("Peer {peer_id} is a slow gossipsub peer");
        }
    }
}

fn on_message(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    propagation_source: PeerId,
    message: gossipsub::Message,
) {
    let folder_id = match state.topic_index.get(&message.topic) {
        Some(id) => id.clone(),
        None => {
            warn!("Gossipsub message on unknown topic {:?} — ignoring", message.topic);
            return;
        }
    };

    let source = match message.source {
        Some(s) => s,
        None => {
            warn!("Anonymous gossipsub message — dropping");
            return;
        }
    };

    let authenticated = state
        .folders
        .get(&folder_id)
        .map(|f| f.authenticated_peers.contains(&source))
        .unwrap_or(false);

    if !authenticated {
        warn!(
            "Gossipsub from unauthenticated peer {source} for folder {} — dropping",
            hex::encode(&folder_id)
        );
        return;
    }

    let pub_sub = match PubSubMessage::decode(message.data.as_ref()) {
        Ok(m) => m,
        Err(e) => {
            warn!("Failed to decode PubSubMessage from {source}: {e}");
            return;
        }
    };

    match pub_sub.message {
        Some(pub_sub_message::Message::HaveMeta(hm)) => {
            on_have_meta(swarm, state, &folder_id, source, propagation_source, hm);
        }
        Some(pub_sub_message::Message::HaveChunk(hc)) => {
            debug!(
                "HaveChunk from {source} for folder {} — ct_hash {}",
                hex::encode(&folder_id),
                hex::encode(&hc.ct_hash),
            );
            if let Some(fs) = state.folders.get(&folder_id) {
                if let Some(tx) = &fs.downloader_tx {
                    let _ = tx.try_send(DownloaderCmd::PeerHasChunk {
                        folder_id,
                        peer_id: source,
                        ct_hash: hc.ct_hash,
                    });
                }
            }
        }
        None => {
            warn!("Empty PubSubMessage from {source}");
        }
    }
}

pub(crate) fn on_have_meta(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    folder_id: &[u8],
    source: PeerId,
    propagation_source: PeerId,
    hm: HaveMeta,
) {
    let rev = match hm.revision {
        Some(r) => r,
        None => {
            warn!("HaveMeta from {source} missing revision — ignoring");
            return;
        }
    };

    info!(
        "[p2p] Received HaveMeta from {source} for folder {} — path_id={} revision={} bitfield {} bytes",
        hex::encode(folder_id),
        hex::encode(&rev.path_id),
        rev.revision,
        hm.bitfield.len(),
    );

    let folder = match state.folders.get_mut(folder_id) {
        Some(f) => f,
        None => return,
    };

    if folder.meta_store.is_none() {
        debug!("[p2p] meta_store not ready, buffering HaveMeta path_id={}", hex::encode(&rev.path_id));
        folder.pending_have_meta.push((source, HaveMeta { revision: Some(rev), bitfield: hm.bitfield }));
        return;
    }

    let meta_store = folder.meta_store.as_ref().unwrap();

    if meta_store.has(&rev.path_id, rev.revision) {
        info!(
            "[p2p] Already have revision path_id={} revision={} — skipping MetaRequest",
            hex::encode(&rev.path_id),
            rev.revision
        );
        return;
    }

    let request_target = if source == propagation_source { source } else { propagation_source };

    let request = SyncRequest {
        folder_id: folder_id.to_vec(),
        request: Some(sync_request::Request::MetaRequest(MetaRequest {
            revision: Some(rev.clone()),
        })),
    };

    swarm.behaviour_mut().sync.send_request(&request_target, request);
    info!("[p2p] Sent MetaRequest for revision {:?} to {request_target}", rev);
}

pub(crate) fn announce_all_known_meta(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    folder_id: &[u8],
) {
    let meta_store = match state.folders.get(folder_id).and_then(|f| f.meta_store.as_ref()) {
        Some(s) => s.clone(),
        None => return,
    };
    for path_revision in meta_store.get_all_revisions() {
        publish_have_meta(swarm, state, folder_id, path_revision, vec![]);
    }
}

/// Send HaveMeta directly to `peer` via the sync request_response protocol,
/// bypassing gossipsub. Called post-handshake so the peer learns our revisions
/// even if the gossipsub mesh has not formed yet.
pub(crate) fn send_direct_have_meta_to_peer(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    folder_id: &[u8],
    peer: &PeerId,
) {
    let meta_store = match state.folders.get(folder_id).and_then(|f| f.meta_store.as_ref()) {
        Some(s) => s.clone(),
        None => return,
    };
    for path_revision in meta_store.get_all_revisions() {
        info!(
            "[p2p] Direct HaveMeta → {peer} for folder {} path_id={} revision={}",
            hex::encode(folder_id),
            hex::encode(&path_revision.path_id),
            path_revision.revision,
        );
        let request = SyncRequest {
            folder_id: folder_id.to_vec(),
            request: Some(sync_request::Request::HaveMeta(HaveMeta {
                revision: Some(path_revision),
                bitfield: vec![],
            })),
        };
        swarm.behaviour_mut().sync.send_request(peer, request);
    }
}

pub(crate) fn publish_have_meta(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    folder_id: &[u8],
    path_revision: PathRevision,
    bitfield: Vec<u8>,
) {
    let folder = match state.folders.get(folder_id) {
        Some(f) => f,
        None => {
            warn!("PublishHaveMeta: unknown folder {}", hex::encode(folder_id));
            return;
        }
    };
    info!(
        "[p2p] Publishing HaveMeta for folder {} path_id={} revision={}",
        hex::encode(folder_id),
        hex::encode(&path_revision.path_id),
        path_revision.revision,
    );
    let topic = folder.have_meta_topic.clone();
    let data = PubSubMessage {
        message: Some(pub_sub_message::Message::HaveMeta(HaveMeta {
            revision: Some(path_revision),
            bitfield,
        })),
    }
    .encode_to_vec();
    match swarm.behaviour_mut().gossipsub.publish(topic, data) {
        Ok(_) => debug!("Published HaveMeta for folder {}", hex::encode(folder_id)),
        Err(gossipsub::PublishError::NoPeersSubscribedToTopic) => {
            debug!("HaveMeta not forwarded — no gossipsub mesh peers yet");
        }
        Err(e) => warn!("Failed to publish HaveMeta: {e}"),
    }
}

pub(crate) fn publish_have_chunk(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    folder_id: &[u8],
    ct_hash: Vec<u8>,
) {
    let folder = match state.folders.get(folder_id) {
        Some(f) => f,
        None => {
            warn!("PublishHaveChunk: unknown folder {}", hex::encode(folder_id));
            return;
        }
    };
    info!(
        "[p2p] Publishing HaveChunk for folder {} ct_hash={}",
        hex::encode(folder_id),
        hex::encode(&ct_hash),
    );
    let topic = folder.have_chunk_topic.clone();
    let data = PubSubMessage {
        message: Some(pub_sub_message::Message::HaveChunk(HaveChunk {
            ct_hash,
        })),
    }
    .encode_to_vec();
    match swarm.behaviour_mut().gossipsub.publish(topic, data) {
        Ok(_) => debug!("Published HaveChunk for folder {}", hex::encode(folder_id)),
        Err(gossipsub::PublishError::NoPeersSubscribedToTopic) => {
            debug!("HaveChunk not forwarded — no gossipsub mesh peers yet");
        }
        Err(e) => warn!("Failed to publish HaveChunk: {e}"),
    }
}
