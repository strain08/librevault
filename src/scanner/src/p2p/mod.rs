//! libp2p swarm setup for Librevault peer discovery and messaging.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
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

use crate::bucket::BucketCmd;
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::ChunkProvider;
use crate::datastream_storage::DataStreamStorage;
use crate::downloader::DownloaderCmd;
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
use protocol::gossip::{have_meta_topic, have_chunk_topic};

const PROTOCOL_FAMILY: &str = "librevault/1.0.0";

// ── Public config types ───────────────────────────────────────────────────────

pub struct FolderConfig {
    pub root_path: PathBuf,
    pub secret: Secret,
    pub meta_store: Option<Arc<SignedMetaStorage>>,
    pub dss: Option<Arc<DataStreamStorage>>,
    pub chunk_store: Option<Arc<dyn ChunkProvider>>,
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
    RegisterDownloader {
        folder_id: Vec<u8>,
        tx: mpsc::Sender<DownloaderCmd>,
    },
    RegisterUploader {
        folder_id: Vec<u8>,
        dss: Arc<DataStreamStorage>,
        chunk_store: Arc<dyn ChunkProvider>,
        enc_storage: Option<Arc<EncStorage>>,
    },
    SendSyncResponse {
        channel: request_response::ResponseChannel<SyncResponse>,
        response: SyncResponse,
    },
    RegisterBucket {
        folder_id: Vec<u8>,
        tx: mpsc::Sender<BucketCmd>,
    },
    RegisterMetaStore {
        folder_id: Vec<u8>,
        store: Arc<SignedMetaStorage>,
    },
    ChokePeer { folder_id: Vec<u8>, peer_id: PeerId },
    UnchokePeer { folder_id: Vec<u8>, peer_id: PeerId },
    SetInterested { folder_id: Vec<u8>, peer_id: PeerId, interested: bool },
}

// ── Handle ────────────────────────────────────────────────────────────────────

pub struct P2PHandle {
    _task: JoinHandle<()>,
    pub cmd_tx: mpsc::Sender<P2PCmd>,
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
    pub root_path: PathBuf,
    pub secret: Secret,
    pub folder_id: Vec<u8>,
    pub authenticated_peers: HashSet<PeerId>,
    pub peer_caps: HashMap<PeerId, u32>,
    pub have_meta_topic: gossipsub::TopicHash,
    pub have_chunk_topic: gossipsub::TopicHash,
    pub meta_store: Option<Arc<SignedMetaStorage>>,
    pub dss: Option<Arc<DataStreamStorage>>,
    pub chunk_store: Option<Arc<dyn ChunkProvider>>,
    pub enc_storage: Option<Arc<EncStorage>>,
    pub downloader_tx: Option<mpsc::Sender<DownloaderCmd>>,
    pub bucket_cmd_tx: Option<mpsc::Sender<BucketCmd>>,
    pub peer_choke: HashMap<PeerId, PeerChokeState>,
    pub pending_have_meta: Vec<(PeerId, HaveMeta)>,
}

impl FolderState {
    pub fn all_peers_lwt_capable(&self) -> bool {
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
}

pub(crate) struct SwarmState {
    pub local_peer_id: PeerId,
    pub folders: HashMap<Vec<u8>, FolderState>,
    pub listen_addrs: Vec<Multiaddr>,
    pub topic_index: HashMap<gossipsub::TopicHash, Vec<u8>>,
    pub pending_block_reqs: HashMap<request_response::OutboundRequestId, (PeerId, Vec<u8>, Vec<Vec<u8>>)>,
    pub peer_book: PeerBook,
}

// ── Entry point ───────────────────────────────────────────────────────────────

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
            let hmt = have_meta_topic(&fc.secret);
            let hct = have_chunk_topic(&fc.secret);
            let state = FolderState {
                root_path: fc.root_path,
                folder_id: folder_id.clone(),
                secret: fc.secret,
                authenticated_peers: HashSet::new(),
                peer_caps: HashMap::new(),
                have_meta_topic: hmt.hash(),
                have_chunk_topic: hct.hash(),
                meta_store: fc.meta_store,
                dss: fc.dss,
                chunk_store: fc.chunk_store,
                enc_storage: None,
                downloader_tx: None,
                bucket_cmd_tx: None,
                peer_choke: HashMap::new(),
                pending_have_meta: Vec::new(),
            };
            (folder_id, state)
        })
        .collect();

    for fs in folder_map.values() {
        let hmt = have_meta_topic(&fs.secret);
        let hct = have_chunk_topic(&fs.secret);
        swarm.behaviour_mut().gossipsub.subscribe(&hmt).expect("gossipsub subscribe");
        swarm.behaviour_mut().gossipsub.subscribe(&hct).expect("gossipsub subscribe");
        info!(
            "Subscribed to gossipsub topics for folder {}",
            hex::encode(&fs.folder_id)
        );
    }

    let topic_index: HashMap<gossipsub::TopicHash, Vec<u8>> = folder_map
        .values()
        .flat_map(|fs| {
            [
                (fs.have_meta_topic.clone(), fs.folder_id.clone()),
                (fs.have_chunk_topic.clone(), fs.folder_id.clone()),
            ]
        })
        .collect();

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
                    if let Some(tx) = &fs.downloader_tx {
                        for ct_hash in ct_hashes {
                            let _ = tx.try_send(DownloaderCmd::BlockFailed { peer_id, ct_hash });
                        }
                    }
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
                state.pending_block_reqs.insert(req_id, (peer_id, folder_id, ct_hashes));
            }
        }
        P2PCmd::SendPushBlockReply { peer_id, folder_id, reply } => {
            let req = SyncRequest {
                folder_id,
                request: Some(sync_request::Request::BlockReply(reply)),
            };
            swarm.behaviour_mut().sync.send_request(&peer_id, req);
        }
        P2PCmd::RegisterDownloader { folder_id, tx } => {
            if let Some(fs) = state.folders.get_mut(&folder_id) {
                fs.downloader_tx = Some(tx);
            }
        }
        P2PCmd::RegisterUploader { folder_id, dss, chunk_store, enc_storage } => {
            if let Some(fs) = state.folders.get_mut(&folder_id) {
                fs.dss = Some(dss);
                fs.chunk_store = Some(chunk_store);
                fs.enc_storage = enc_storage;
            }
        }
        P2PCmd::RegisterBucket { folder_id, tx } => {
            if let Some(fs) = state.folders.get_mut(&folder_id) {
                fs.bucket_cmd_tx = Some(tx);
            }
        }
        P2PCmd::RegisterMetaStore { folder_id, store } => {
            if let Some(fs) = state.folders.get_mut(&folder_id) {
                fs.meta_store = Some(store);
                let pending = std::mem::take(&mut fs.pending_have_meta);
                for (source, hm) in pending {
                    protocol::gossip::on_have_meta(swarm, state, &folder_id, source, source, hm);
                }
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
            state.listen_addrs.push(address);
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
                    if let Some(tx) = &folder.downloader_tx {
                        let _ = tx.try_send(DownloaderCmd::PeerGone { peer_id });
                    }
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
