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
//! | request_response (handshake) | Folder auth handshake (§2.2) |
//! | request_response (sync) | Meta and block transfer (§2.3+) |
//!
//! Transport stack: TCP → Noise XX (mutual auth + encryption) → Yamux.
//!
//! # Folder auth handshake (Phase 2.2)
//!
//! After every Noise connection the daemon initiates a `FolderHandshake` for
//! each active folder via `request_response`.  Token formula:
//!
//! `auth_token = HMAC-SHA3-256(symmetric_key, sender_peer_id || receiver_peer_id)`
//!
//! Both sides must verify the token before admitting the peer into the folder's
//! authenticated peer-set.  Only authenticated peers receive metadata or chunks.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use futures::StreamExt;
use libp2p::{
    Multiaddr, PeerId, SwarmBuilder,
    gossipsub,
    identify,
    identity::Keypair,
    kad::{self, store::MemoryStore},
    mdns,
    multiaddr::multiaddr,
    noise,
    request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux,
};
use prost::Message as ProstMessage;
use librevault_core::proto::{
    FolderHandshake, HaveChunk, HaveMeta, PathRevision, PubSubMessage, SyncRequest, SyncResponse,
    pub_sub_message,
};
use librevault_core::secret::Secret;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub mod handshake;
use handshake::{HandshakeCodec, HANDSHAKE_PROTOCOL, capabilities_for};
pub mod sync_codec;
use sync_codec::{SyncCodec, SYNC_PROTOCOL};

const PROTOCOL_FAMILY: &str = "librevault/1.0.0";

// ── Gossipsub topic helpers ───────────────────────────────────────────────────

fn have_meta_topic(folder_id: &[u8]) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(format!("have_meta/{}", hex::encode(folder_id)))
}

fn have_chunk_topic(folder_id: &[u8]) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(format!("have_chunk/{}", hex::encode(folder_id)))
}

// ── Public config types ───────────────────────────────────────────────────────

/// Per-folder configuration passed to [`spawn_p2p`].
pub struct FolderConfig {
    /// The folder secret (any tier that holds the symmetric key — A or B).
    pub secret: Secret,
}

// ── Commands ──────────────────────────────────────────────────────────────────

pub enum P2PCmd {
    /// Dial a specific multiaddr (used in tests and explicit peer add).
    Dial(Multiaddr),
    /// Query the current listen addresses.
    GetListenAddrs(oneshot::Sender<Vec<Multiaddr>>),
    /// Query the authenticated peer-set for a folder.
    GetAuthPeers {
        folder_id: Vec<u8>,
        reply: oneshot::Sender<HashSet<PeerId>>,
    },
    /// Broadcast a HaveMeta announcement on the folder's gossipsub topic (§2.4).
    PublishHaveMeta {
        folder_id: Vec<u8>,
        path_revision: PathRevision,
        bitfield: Vec<u8>,
    },
    /// Broadcast a HaveChunk announcement on the folder's gossipsub topic (§2.4).
    PublishHaveChunk {
        folder_id: Vec<u8>,
        ct_hash: Vec<u8>,
    },
}

// ── Handle ────────────────────────────────────────────────────────────────────

/// Handle to the running P2P task.  Dropping this handle stops the task.
pub struct P2PHandle {
    _task: JoinHandle<()>,
    cmd_tx: mpsc::Sender<P2PCmd>,
}

impl P2PHandle {
    pub async fn dial(&self, addr: Multiaddr) {
        let _ = self.cmd_tx.send(P2PCmd::Dial(addr)).await;
    }

    pub async fn listen_addrs(&self) -> Vec<Multiaddr> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(P2PCmd::GetListenAddrs(tx)).await;
        rx.await.unwrap_or_default()
    }

    pub async fn auth_peers(&self, folder_id: Vec<u8>) -> HashSet<PeerId> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(P2PCmd::GetAuthPeers { folder_id, reply: tx }).await;
        rx.await.unwrap_or_default()
    }

    /// Broadcast a HaveMeta announcement for `folder_id` (§2.4).
    pub async fn publish_have_meta(
        &self,
        folder_id: Vec<u8>,
        path_revision: PathRevision,
        bitfield: Vec<u8>,
    ) {
        let _ = self
            .cmd_tx
            .send(P2PCmd::PublishHaveMeta { folder_id, path_revision, bitfield })
            .await;
    }

    /// Broadcast a HaveChunk announcement for `folder_id` (§2.4).
    pub async fn publish_have_chunk(&self, folder_id: Vec<u8>, ct_hash: Vec<u8>) {
        let _ = self
            .cmd_tx
            .send(P2PCmd::PublishHaveChunk { folder_id, ct_hash })
            .await;
    }
}

// ── Swarm behaviour ───────────────────────────────────────────────────────────

#[derive(NetworkBehaviour)]
struct NodeBehaviour {
    mdns: mdns::tokio::Behaviour,
    gossipsub: gossipsub::Behaviour,
    identify: identify::Behaviour,
    kad: kad::Behaviour<MemoryStore>,
    handshake: request_response::Behaviour<HandshakeCodec>,
    sync: request_response::Behaviour<SyncCodec>,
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

        let handshake = request_response::Behaviour::<HandshakeCodec>::new(
            [(HANDSHAKE_PROTOCOL.to_string(), request_response::ProtocolSupport::Full)],
            request_response::Config::default(),
        );

        let sync = request_response::Behaviour::<SyncCodec>::new(
            [(SYNC_PROTOCOL.to_string(), request_response::ProtocolSupport::Full)],
            request_response::Config::default(),
        );

        Self { mdns, gossipsub, identify, kad, handshake, sync }
    }
}

// ── Per-folder state ──────────────────────────────────────────────────────────

struct FolderState {
    secret: Secret,
    folder_id: Vec<u8>,
    authenticated_peers: HashSet<PeerId>,
    /// TopicHash for the `have_meta/{folder_id_hex}` gossipsub topic.
    have_meta_topic: gossipsub::TopicHash,
    /// TopicHash for the `have_chunk/{folder_id_hex}` gossipsub topic.
    have_chunk_topic: gossipsub::TopicHash,
}

struct SwarmState {
    local_peer_id: PeerId,
    folders: HashMap<Vec<u8>, FolderState>,
    listen_addrs: Vec<Multiaddr>,
    /// Reverse index: gossipsub TopicHash → folder_id for fast message routing.
    topic_index: HashMap<gossipsub::TopicHash, Vec<u8>>,
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Build and start the libp2p swarm.
///
/// `id_keys` — persistent Ed25519 node identity from [`IdentityKeeper`](crate::identity::IdentityKeeper).
/// `folders` — list of active sync folders; used to initiate and verify folder
///             auth handshakes on every new connection.
pub fn spawn_p2p(id_keys: Keypair, folders: Vec<FolderConfig>) -> P2PHandle {
    let local_peer_id = PeerId::from(id_keys.public());
    info!("Local peer id: {local_peer_id}");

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

    let folder_map: HashMap<Vec<u8>, FolderState> = folders
        .into_iter()
        .map(|fc| {
            let folder_id = fc.secret.get_id();
            let hmt = have_meta_topic(&folder_id);
            let hct = have_chunk_topic(&folder_id);
            let state = FolderState {
                folder_id: folder_id.clone(),
                secret: fc.secret,
                authenticated_peers: HashSet::new(),
                have_meta_topic: hmt.hash(),
                have_chunk_topic: hct.hash(),
            };
            (folder_id, state)
        })
        .collect();

    // Subscribe to gossipsub topics for each folder.
    for fs in folder_map.values() {
        let hmt = have_meta_topic(&fs.folder_id);
        let hct = have_chunk_topic(&fs.folder_id);
        swarm.behaviour_mut().gossipsub.subscribe(&hmt).expect("gossipsub subscribe");
        swarm.behaviour_mut().gossipsub.subscribe(&hct).expect("gossipsub subscribe");
        info!(
            "Subscribed to gossipsub topics for folder {}",
            hex::encode(&fs.folder_id)
        );
    }

    // Build reverse topic → folder_id index.
    let topic_index: HashMap<gossipsub::TopicHash, Vec<u8>> = folder_map
        .values()
        .flat_map(|fs| {
            [
                (fs.have_meta_topic.clone(), fs.folder_id.clone()),
                (fs.have_chunk_topic.clone(), fs.folder_id.clone()),
            ]
        })
        .collect();

    let mut swarm_state = SwarmState {
        local_peer_id,
        folders: folder_map,
        listen_addrs: Vec::new(),
        topic_index,
    };

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<P2PCmd>(64);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                event = swarm.select_next_some() => {
                    handle_swarm_event(&mut swarm, &mut swarm_state, event);
                }
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(P2PCmd::Dial(addr)) => {
                            if let Err(e) = swarm.dial(addr.clone()) {
                                warn!("Dial {addr} failed: {e}");
                            }
                        }
                        Some(P2PCmd::GetListenAddrs(reply)) => {
                            let _ = reply.send(swarm_state.listen_addrs.clone());
                        }
                        Some(P2PCmd::GetAuthPeers { folder_id, reply }) => {
                            let peers = swarm_state.folders
                                .get(&folder_id)
                                .map(|f| f.authenticated_peers.clone())
                                .unwrap_or_default();
                            let _ = reply.send(peers);
                        }
                        Some(P2PCmd::PublishHaveMeta { folder_id, path_revision, bitfield }) => {
                            publish_have_meta(
                                &mut swarm,
                                &swarm_state,
                                &folder_id,
                                path_revision,
                                bitfield,
                            );
                        }
                        Some(P2PCmd::PublishHaveChunk { folder_id, ct_hash }) => {
                            publish_have_chunk(&mut swarm, &swarm_state, &folder_id, ct_hash);
                        }
                        None => break,
                    }
                }
            }
        }
    });

    P2PHandle { _task: task, cmd_tx }
}

// ── Event handling ────────────────────────────────────────────────────────────

fn handle_swarm_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    event: SwarmEvent<NodeBehaviourEvent>,
) {
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            info!("Listening on {address}");
            state.listen_addrs.push(address);
        }

        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            info!("Connected to {peer_id}");
            initiate_handshakes(swarm, state, peer_id);
        }

        SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
            info!("Disconnected from {peer_id}: {cause:?}");
            for folder in state.folders.values_mut() {
                folder.authenticated_peers.remove(&peer_id);
            }
        }

        SwarmEvent::IncomingConnectionError { error, .. } => {
            warn!("Incoming connection error: {error}");
        }

        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            warn!("Outgoing connection error to {peer_id:?}: {error}");
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Handshake(ev)) => {
            handle_handshake_event(swarm, state, ev);
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Sync(ev)) => {
            handle_sync_event(state, ev);
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Gossipsub(ev)) => {
            handle_gossipsub_event(state, ev);
        }

        SwarmEvent::Behaviour(other) => {
            debug!("{other:?}");
        }

        other => {
            debug!("{other:?}");
        }
    }
}

/// Send a `FolderHandshake` request for every active folder to the new peer.
fn initiate_handshakes(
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
            capabilities: capabilities_for(&folder.secret),
        };
        swarm.behaviour_mut().handshake.send_request(&peer_id, hs);
    }
}

fn handle_handshake_event(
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
            on_handshake_response(state, peer, response);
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

/// Verify an incoming `FolderHandshake` request and reply with our own token.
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

    // Verify: sender used HMAC(secret, peer || local)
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

    // Reply: we send HMAC(secret, local || peer)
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
        capabilities: capabilities_for(&folder.secret),
    };

    if swarm.behaviour_mut().handshake.send_response(channel, reply).is_err() {
        warn!("Failed to send handshake reply to {peer}");
        return;
    }

    folder.authenticated_peers.insert(peer);
    info!(
        "Peer {peer} admitted to folder {} (responder)",
        hex::encode(&request.folder_id)
    );
}

/// Verify the handshake reply received by the initiator.
fn on_handshake_response(state: &mut SwarmState, peer: PeerId, response: FolderHandshake) {
    let folder = match state.folders.get_mut(response.folder_id.as_slice()) {
        Some(f) => f,
        None => {
            warn!("Handshake reply for unknown folder from {peer}");
            return;
        }
    };

    // Responder sent HMAC(secret, peer || local); we verify the same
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

    folder.authenticated_peers.insert(peer);
    info!(
        "Peer {peer} admitted to folder {} (initiator)",
        hex::encode(&response.folder_id)
    );
}

// ── Gossipsub event handler (§2.4) ───────────────────────────────────────────

fn handle_gossipsub_event(state: &mut SwarmState, event: gossipsub::Event) {
    match event {
        gossipsub::Event::Message { propagation_source, message, .. } => {
            on_gossipsub_message(state, propagation_source, message);
        }
        gossipsub::Event::Subscribed { peer_id, topic } => {
            debug!("Peer {peer_id} subscribed to {topic}");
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

fn on_gossipsub_message(
    state: &mut SwarmState,
    _propagation_source: PeerId,
    message: gossipsub::Message,
) {
    let folder_id = match state.topic_index.get(&message.topic) {
        Some(id) => id.clone(),
        None => {
            warn!("Gossipsub message on unknown topic {:?} — ignoring", message.topic);
            return;
        }
    };

    // ValidationMode::Strict guarantees source is always present.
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
            debug!(
                "HaveMeta from {source} for folder {} — revision {:?} bitfield {} bytes",
                hex::encode(&folder_id),
                hm.revision,
                hm.bitfield.len(),
            );
            // §2.5: MetaDownloader will request this revision if unknown.
        }
        Some(pub_sub_message::Message::HaveChunk(hc)) => {
            debug!(
                "HaveChunk from {source} for folder {} — ct_hash {}",
                hex::encode(&folder_id),
                hex::encode(&hc.ct_hash),
            );
            // §2.7/2.8: Downloader will request this block if needed.
        }
        None => {
            warn!("Empty PubSubMessage from {source}");
        }
    }
}

// ── Gossipsub publish helpers (§2.4) ─────────────────────────────────────────

fn publish_have_meta(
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

fn publish_have_chunk(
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
    let topic = folder.have_chunk_topic.clone();
    let data = PubSubMessage {
        message: Some(pub_sub_message::Message::HaveChunk(HaveChunk { ct_hash })),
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

// ── Sync protocol event handler (§2.3 stub) ──────────────────────────────────

/// Handle incoming sync protocol events.
///
/// Auth rule: only authenticated peers may exchange metadata or blocks.
/// Requests from unauthenticated peers are silently dropped; the substream
/// closes and the requester receives `OutboundFailure`.
///
/// Actual request handling (MetaRequest → MetaReply, BlockRequest → BlockReply)
/// is implemented in §2.5 and §2.7/2.8 respectively.
fn handle_sync_event(
    state: &mut SwarmState,
    event: request_response::Event<SyncRequest, SyncResponse>,
) {
    match event {
        request_response::Event::Message {
            peer,
            message: request_response::Message::Request { request, .. },
            ..
        } => {
            let folder_id = &request.folder_id;
            let authenticated = state
                .folders
                .get(folder_id.as_slice())
                .map(|f| f.authenticated_peers.contains(&peer))
                .unwrap_or(false);

            if !authenticated {
                warn!(
                    "Sync request from unauthenticated peer {peer} for folder {} — dropping",
                    hex::encode(folder_id)
                );
                // ResponseChannel is dropped here; substream closes.
                return;
            }

            // Authenticated — log and drop until §2.5/2.7 implement handlers.
            debug!("Sync request from {peer} for folder {} — not yet handled", hex::encode(folder_id));
        }

        request_response::Event::Message {
            peer,
            message: request_response::Message::Response { response, .. },
            ..
        } => {
            let folder_id = &response.folder_id;
            let authenticated = state
                .folders
                .get(folder_id.as_slice())
                .map(|f| f.authenticated_peers.contains(&peer))
                .unwrap_or(false);

            if !authenticated {
                warn!(
                    "Sync response from unauthenticated peer {peer} for folder {} — dropping",
                    hex::encode(folder_id)
                );
                return;
            }

            debug!("Sync response from {peer} for folder {} — not yet handled", hex::encode(folder_id));
        }

        request_response::Event::OutboundFailure { peer, error, .. } => {
            warn!("Sync send failure to {peer}: {error}");
        }

        request_response::Event::InboundFailure { peer, error, .. } => {
            warn!("Sync receive failure from {peer}: {error}");
        }

        request_response::Event::ResponseSent { .. } => {}
    }
}
