//! libp2p swarm setup for Librevault peer discovery and messaging.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use futures::StreamExt;
pub use libp2p::{Multiaddr, PeerId};
use libp2p::{
    SwarmBuilder,
    gossipsub,
    identify,
    identity::Keypair,
    mdns,
    multiaddr::multiaddr,
    noise,
    request_response,
    swarm::{SwarmEvent, dial_opts::{DialOpts, PeerCondition}},
    tcp, yamux,
};
use librevault_core::proto::{
    self, BlockReply, PathRevision, SyncRequest, SyncResponse,
    sync_request, HaveMeta,
};

use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::ChunkProvider;
use crate::datastream_storage::DataStreamStorage;
use crate::folder_engine::FolderCmd;
use librevault_core::secret::Secret;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub mod handshake;
pub mod sync_codec;
pub mod peer_book;
pub mod pex_codec;
pub mod behaviour;
pub mod protocol;

use behaviour::NodeBehaviour;
use peer_book::PeerBook;
use pex_codec::PexRequest;
use crate::signed_meta_storage::SignedMetaStorage;


const PROTOCOL_FAMILY: &str = "librevault/1.0.0";

// ── Public config types ───────────────────────────────────────────────────────

/// Configuration passed when registering a folder with the P2P layer.
///
/// Step 6: simplified to only the folder identity and the single outbound
/// channel back to the `FolderEngine` that owns this folder.
pub struct FolderConfig {
    pub folder_id: Vec<u8>,
    pub secret: Secret,
    pub folder_tx: tokio::sync::mpsc::Sender<crate::folder_engine::FolderCmd>,
    // Upload resources — still provided by bucket/builder until the uploader
    // is moved into FolderEngine proper.
    pub dss: Option<Arc<DataStreamStorage>>,
    pub chunk_store: Option<Arc<dyn ChunkProvider>>,
    pub enc_storage: Option<Arc<EncStorage>>,
    pub meta_store: Option<Arc<SignedMetaStorage>>,
}

// ── Commands ──────────────────────────────────────────────────────────────────

pub enum P2PCmd {
    Dial(Multiaddr),
    GetListenAddrs(oneshot::Sender<Vec<Multiaddr>>),
    GetAuthPeers {
        folder_id: Vec<u8>,
        reply: oneshot::Sender<HashSet<PeerId>>,
    },
    GetAllPeersLwtCapable {
        folder_id: Vec<u8>,
        reply: oneshot::Sender<bool>,
    },
    PublishHaveMeta {
        folder_id: Vec<u8>,
        path_revision: PathRevision,
        bitfield: Vec<u8>,
    },
    PublishHaveChunk {
        folder_id: Vec<u8>,
        ct_hash: Vec<u8>,
    },
    SendBlockRequest {
        peer_id: PeerId,
        folder_id: Vec<u8>,
        ct_hashes: Vec<Vec<u8>>,
    },
    SendPushBlockReply {
        peer_id: PeerId,
        folder_id: Vec<u8>,
        reply: BlockReply,
    },
    SendSyncResponse {
        channel: request_response::ResponseChannel<SyncResponse>,
        response: SyncResponse,
    },
    /// Register a folder with the P2P layer (replaces the four RegisterX variants).
    RegisterFolder { config: FolderConfig },
    /// Unregister a folder: stop routing messages and unsubscribe gossipsub topics.
    UnregisterFolder { folder_id: Vec<u8> },
    ChokePeer { folder_id: Vec<u8>, peer_id: PeerId },
    UnchokePeer { folder_id: Vec<u8>, peer_id: PeerId },
    SetInterested { folder_id: Vec<u8>, peer_id: PeerId, interested: bool },
}

// ── Handle ────────────────────────────────────────────────────────────────────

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

    pub async fn all_peers_lwt_capable(&self, folder_id: Vec<u8>) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(P2PCmd::GetAllPeersLwtCapable { folder_id, reply: tx }).await;
        rx.await.unwrap_or(false)
    }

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

    pub async fn publish_have_chunk(&self, folder_id: Vec<u8>, ct_hash: Vec<u8>) {
        let _ = self
            .cmd_tx
            .send(P2PCmd::PublishHaveChunk { folder_id, ct_hash })
            .await;
    }

    pub fn cmd_tx(&self) -> mpsc::Sender<P2PCmd> {
        self.cmd_tx.clone()
    }

    pub async fn register_folder(&self, config: FolderConfig) {
        let _ = self.cmd_tx.send(P2PCmd::RegisterFolder { config }).await;
    }

    pub async fn unregister_folder(&self, folder_id: Vec<u8>) {
        let _ = self.cmd_tx.send(P2PCmd::UnregisterFolder { folder_id }).await;
    }

    pub async fn choke_peer(&self, folder_id: Vec<u8>, peer_id: PeerId) {
        let _ = self.cmd_tx.send(P2PCmd::ChokePeer { folder_id, peer_id }).await;
    }

    pub async fn unchoke_peer(&self, folder_id: Vec<u8>, peer_id: PeerId) {
        let _ = self.cmd_tx.send(P2PCmd::UnchokePeer { folder_id, peer_id }).await;
    }

    pub async fn set_interested(&self, folder_id: Vec<u8>, peer_id: PeerId, interested: bool) {
        let _ = self.cmd_tx.send(P2PCmd::SetInterested { folder_id, peer_id, interested }).await;
    }
}

// ── State ─────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
pub(crate) struct PeerChokeState {
    pub am_choking: bool,
    pub am_interested: bool,
    pub peer_choking: bool,
    pub peer_interested: bool,
}

impl Default for PeerChokeState {
    fn default() -> Self {
        Self {
            am_choking: false,
            am_interested: true,
            peer_choking: false,
            peer_interested: false,
        }
    }
}

pub(crate) struct FolderState {
    pub(in crate::p2p) secret: Secret,
    pub(in crate::p2p) folder_id: Vec<u8>,
    pub(in crate::p2p) authenticated_peers: HashSet<PeerId>,
    pub(in crate::p2p) peer_caps: HashMap<PeerId, u32>,
    pub(in crate::p2p) have_meta_topic: gossipsub::TopicHash,
    pub(in crate::p2p) have_chunk_topic: gossipsub::TopicHash,
    /// Upload resources — needed for serving BlockRequest / MetaRequest.
    pub(in crate::p2p) meta_store: Option<Arc<SignedMetaStorage>>,
    pub(in crate::p2p) dss: Option<Arc<DataStreamStorage>>,
    pub(in crate::p2p) chunk_store: Option<Arc<dyn ChunkProvider>>,
    pub(in crate::p2p) enc_storage: Option<Arc<EncStorage>>,
    /// Single outbound channel — replaced the four Optional senders (Step 6).
    pub(in crate::p2p) folder_tx: mpsc::Sender<FolderCmd>,
    pub(in crate::p2p) peer_choke: HashMap<PeerId, PeerChokeState>,
    pub(in crate::p2p) pending_have_meta: Vec<(PeerId, HaveMeta)>,
}

impl FolderState {
    pub(in crate::p2p) fn all_peers_lwt_capable(&self) -> bool {
        use handshake::{CAP_MTIME_PRECISE, CAP_TIME_TRUSTED};
        let required = CAP_TIME_TRUSTED | CAP_MTIME_PRECISE;
        !self.authenticated_peers.is_empty()
            && self.authenticated_peers.iter().all(|p| {
                self.peer_caps
                    .get(p)
                    .map(|&c| c & required == required)
                    .unwrap_or(false)
            })
    }

    pub(in crate::p2p) fn add_authenticated_peer(&mut self, peer: PeerId, caps: u32) {
        self.peer_caps.insert(peer, caps);
        self.authenticated_peers.insert(peer);
        self.peer_choke.entry(peer).or_default();
        tracing::trace!(peer = %peer, folder = %hex::encode(&self.folder_id), "peer authenticated");
    }
}

pub(crate) struct SwarmState {
    pub(in crate::p2p) local_peer_id: PeerId,
    pub(in crate::p2p) folders: HashMap<Vec<u8>, FolderState>,
    pub(in crate::p2p) listen_addrs: Vec<Multiaddr>,
    pub(in crate::p2p) topic_index: HashMap<gossipsub::TopicHash, Vec<u8>>,
    pub(in crate::p2p) pending_block_reqs: HashMap<request_response::OutboundRequestId, (PeerId, Vec<u8>, Vec<Vec<u8>>)>,
    pub(in crate::p2p) peer_book: PeerBook,
}

impl SwarmState {
    fn add_listen_addr(&mut self, addr: Multiaddr) {
        tracing::trace!(addr = %addr, "new listen address");
        self.listen_addrs.push(addr);
    }

    fn track_block_req(
        &mut self,
        req_id: request_response::OutboundRequestId,
        peer: PeerId,
        folder_id: Vec<u8>,
        ct_hashes: Vec<Vec<u8>>,
    ) {
        self.pending_block_reqs.insert(req_id, (peer, folder_id, ct_hashes));
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

pub fn spawn_p2p(id_keys: Keypair) -> P2PHandle {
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

    let folder_map: HashMap<Vec<u8>, FolderState> = HashMap::new();
    let topic_index: HashMap<gossipsub::TopicHash, Vec<u8>> = HashMap::new();

    let swarm_state = SwarmState {
        local_peer_id,
        folders: folder_map,
        listen_addrs: Vec::new(),
        topic_index,
        pending_block_reqs: HashMap::new(),
        peer_book: PeerBook::new(),
    };

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<P2PCmd>(64);
    let swarm_state = Arc::new(tokio::sync::Mutex::new(swarm_state));
    let state_for_task = swarm_state.clone();
    let cmd_tx_for_task = cmd_tx.clone();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                event = swarm.select_next_some() => {
                    let mut state_guard = state_for_task.lock().await;
                    handle_swarm_event(&mut swarm, &mut state_guard, state_for_task.clone(), event, &cmd_tx_for_task);
                }
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    let mut state_guard = state_for_task.lock().await;
                    on_p2p_cmd(&mut swarm, &mut state_guard, cmd).await;
                }
            }
        }
    });

    P2PHandle { _task: task, cmd_tx }
}

async fn on_p2p_cmd(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    cmd: P2PCmd,
) {
    match cmd {
        P2PCmd::Dial(addr) => {
            if let Err(e) = swarm.dial(addr.clone()) {
                warn!("Dial {addr} failed: {e}");
            }
        }
        P2PCmd::GetListenAddrs(reply) => {
            let _ = reply.send(state.listen_addrs.clone());
        }
        P2PCmd::GetAuthPeers { folder_id, reply } => {
            let peers = state.folders
                .get(&folder_id)
                .map(|f| f.authenticated_peers.clone())
                .unwrap_or_default();
            let _ = reply.send(peers);
        }
        P2PCmd::GetAllPeersLwtCapable { folder_id, reply } => {
            let capable = state.folders
                .get(&folder_id)
                .map(|f| f.all_peers_lwt_capable())
                .unwrap_or(false);
            let _ = reply.send(capable);
        }
        P2PCmd::PublishHaveMeta { folder_id, path_revision, bitfield } => {
            protocol::gossip::publish_have_meta(swarm, state, &folder_id, path_revision, bitfield);
        }
        P2PCmd::PublishHaveChunk { folder_id, ct_hash } => {
            protocol::gossip::publish_have_chunk(swarm, state, &folder_id, ct_hash);
        }
        P2PCmd::SendBlockRequest { peer_id, folder_id, ct_hashes } => {
            let peer_choking = state.folders.get(&folder_id)
                .and_then(|fs| fs.peer_choke.get(&peer_id))
                .map(|s| s.peer_choking)
                .unwrap_or(false);
            if peer_choking {
                if let Some(fs) = state.folders.get(&folder_id) {
                    let _ = fs.folder_tx.try_send(FolderCmd::BlocksFailed {
                        peer: peer_id,
                        ct_hashes,
                    });
                }
            } else {
                let req = SyncRequest {
                    folder_id: folder_id.clone(),
                    request: Some(sync_request::Request::BlockRequest(proto::BlockRequest {
                        chunks: ct_hashes.iter().map(|h| proto::BlockRequestItem {
                            ct_hash: h.clone(),
                            offset: 0,
                            size: 0,
                        }).collect(),
                    })),
                };
                let req_id = swarm.behaviour_mut().sync.send_request(&peer_id, req);
                state.track_block_req(req_id, peer_id, folder_id, ct_hashes);
            }
        }
        P2PCmd::SendPushBlockReply { peer_id, folder_id, reply } => {
            let req = SyncRequest {
                folder_id,
                request: Some(sync_request::Request::BlockReply(reply)),
            };
            swarm.behaviour_mut().sync.send_request(&peer_id, req);
        }
        P2PCmd::RegisterFolder { config } => {
            let folder_id = config.folder_id.clone();
            let meta_topic = protocol::gossip::have_meta_topic(&config.secret);
            let chunk_topic = protocol::gossip::have_chunk_topic(&config.secret);
            let meta_hash = meta_topic.hash();
            let chunk_hash = chunk_topic.hash();
            let _ = swarm.behaviour_mut().gossipsub.subscribe(&meta_topic);
            let _ = swarm.behaviour_mut().gossipsub.subscribe(&chunk_topic);
            state.topic_index.insert(meta_hash.clone(), folder_id.clone());
            state.topic_index.insert(chunk_hash.clone(), folder_id.clone());
            let fs = FolderState {
                secret: config.secret,
                folder_id: folder_id.clone(),
                authenticated_peers: HashSet::new(),
                peer_caps: HashMap::new(),
                have_meta_topic: meta_hash,
                have_chunk_topic: chunk_hash,
                meta_store: config.meta_store,
                dss: config.dss,
                chunk_store: config.chunk_store,
                enc_storage: config.enc_storage,
                folder_tx: config.folder_tx,
                peer_choke: HashMap::new(),
                pending_have_meta: Vec::new(),
            };
            state.folders.insert(folder_id.clone(), fs);
            tracing::info!(folder = %hex::encode(&folder_id), "folder registered with P2P");
            // Initiate handshakes with any peers that are already connected
            // but haven't authenticated for this folder yet.
            let connected: Vec<PeerId> = swarm.connected_peers().copied().collect();
            for peer in connected {
                protocol::handshake::initiate_handshakes(swarm, state, peer);
            }
        }
        P2PCmd::UnregisterFolder { folder_id } => {
            if let Some(fs) = state.folders.remove(&folder_id) {
                let meta_topic = protocol::gossip::have_meta_topic(&fs.secret);
                let chunk_topic = protocol::gossip::have_chunk_topic(&fs.secret);
                let _ = swarm.behaviour_mut().gossipsub.unsubscribe(&meta_topic);
                let _ = swarm.behaviour_mut().gossipsub.unsubscribe(&chunk_topic);
                state.topic_index.remove(&fs.have_meta_topic);
                state.topic_index.remove(&fs.have_chunk_topic);
                tracing::info!(folder = %hex::encode(&folder_id), "folder unregistered from P2P");
            }
        }
        P2PCmd::SendSyncResponse { channel, response } => {
            let _ = swarm.behaviour_mut().sync.send_response(channel, response);
        }
        P2PCmd::ChokePeer { folder_id, peer_id } => {
            protocol::sync::on_choke_cmd(swarm, state, &folder_id, &peer_id, true);
        }
        P2PCmd::UnchokePeer { folder_id, peer_id } => {
            protocol::sync::on_choke_cmd(swarm, state, &folder_id, &peer_id, false);
        }
        P2PCmd::SetInterested { folder_id, peer_id, interested } => {
            protocol::sync::on_interest_cmd(swarm, state, &folder_id, &peer_id, interested);
        }
    }
}

fn handle_swarm_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    state_arc: Arc<tokio::sync::Mutex<SwarmState>>,
    event: SwarmEvent<behaviour::NodeBehaviourEvent>,
    cmd_tx: &mpsc::Sender<P2PCmd>,
) {
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            info!("Listening on {address}");
            state.add_listen_addr(address);
        }
        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            info!("Connected to {peer_id}");
            protocol::handshake::initiate_handshakes(swarm, state, peer_id);
            swarm.behaviour_mut().pex.send_request(&peer_id, PexRequest);
        }
        SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
            info!("Disconnected from {peer_id}: {cause:?}");
            for folder in state.folders.values_mut() {
                let was_authenticated = folder.authenticated_peers.remove(&peer_id);
                folder.peer_caps.remove(&peer_id);
                folder.peer_choke.remove(&peer_id);
                if was_authenticated {
                    let _ = folder.folder_tx.try_send(FolderCmd::PeerLeft { peer: peer_id });
                }
            }
        }
        SwarmEvent::Behaviour(behaviour::NodeBehaviourEvent::Handshake(ev)) => {
            protocol::handshake::handle_event(swarm, state, ev);
        }
        SwarmEvent::Behaviour(behaviour::NodeBehaviourEvent::Sync(ev)) => {
            protocol::sync::handle_event(swarm, state, state_arc, ev, cmd_tx);
        }
        SwarmEvent::Behaviour(behaviour::NodeBehaviourEvent::Pex(ev)) => {
            protocol::pex::handle_event(swarm, state, ev);
        }
        SwarmEvent::Behaviour(behaviour::NodeBehaviourEvent::Gossipsub(ev)) => {
            protocol::gossip::handle_event(swarm, state, ev);
        }
        SwarmEvent::Behaviour(behaviour::NodeBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
            state.peer_book.merge(peer_id, info.listen_addrs);
        }
        SwarmEvent::Behaviour(behaviour::NodeBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
            for (peer_id, addr) in peers {
                if !swarm.is_connected(&peer_id) {
                    let opts = DialOpts::peer_id(peer_id)
                        .addresses(vec![addr])
                        .condition(PeerCondition::Disconnected)
                        .build();
                    let _ = swarm.dial(opts);
                }
            }
        }
        _ => {}
    }
}
