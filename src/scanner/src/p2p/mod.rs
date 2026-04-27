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
//! | Peer Exchange (PEX) | WAN gossip-style peer list exchange |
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
//!
//! # Meta sync (Phase 2.5)
//!
//! When a peer announces a `HaveMeta` gossipsub message:
//! 1. Check `SignedMetaStorage` — if the revision is unknown, send `MetaRequest`.
//! 2. On `MetaRequest`: look up the `SignedMeta` and reply with `MetaReply`.
//! 3. On `MetaReply`: verify the Ed25519 signature against the folder secret (Rule 3);
//!    if valid, store the `SignedMeta`.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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
    swarm::{NetworkBehaviour, SwarmEvent, dial_opts::{DialOpts, PeerCondition}},
    tcp, yamux,
};
use prost::Message as ProstMessage;
use librevault_core::indexer::reference::ReferenceExt;
use librevault_core::proto::{
    BlockReply, BlockReplyItem, BlockRequest, ChokeSignal, EncryptedData, FolderHandshake,
    HaveChunk, HaveMeta, InterestedSignal, MetaReply, MetaRequest, NotInterestedSignal,
    ObjectMetadata, PathRevision, PubSubMessage, ReferenceHash, SyncRequest, SyncResponse,
    UnchokeSignal, pub_sub_message, sync_request, sync_response,
};

use crate::bucket::BucketCmd;
use crate::chunkstorage::enc::EncStorage;
use crate::chunkstorage::ChunkProvider;
use librevault_core::chunk::ChunkSink;
use crate::datastream_storage::DataStreamStorage;
use crate::downloader::DownloaderCmd;
use crate::rdb::RocksDBObjectCRUD;
use librevault_core::encryption::EncryptedDataExt;
use librevault_core::proto::{ChunkMetadata, DataStream};
use librevault_core::secret::Secret;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub mod handshake;
use handshake::{HandshakeCodec, HANDSHAKE_PROTOCOL, capabilities_for};
pub mod sync_codec;
use sync_codec::{SyncCodec, SYNC_PROTOCOL};
pub mod peer_book;
use peer_book::{PeerBook, lan_first};
pub mod pex_codec;
use pex_codec::{PexCodec, PEX_PROTOCOL, PexRequest, PexReply};

use crate::signed_meta_storage::{SignedMetaStorage, path_id_of, revision_of};

const PROTOCOL_FAMILY: &str = "librevault/1.0.0";

// ── Gossipsub topic helpers ───────────────────────────────────────────────────
//
// Topic IDs are HMAC-SHA3-256(symmetric_key, topic_name) so they reveal nothing
// to unauthorized observers (§3.8b / daemon-simplify.md §3).

fn have_meta_topic(secret: &Secret) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(
        secret.derive_gossip_topic("have_meta").expect("have_meta topic derivation"),
    )
}

fn have_chunk_topic(secret: &Secret) -> gossipsub::IdentTopic {
    gossipsub::IdentTopic::new(
        secret.derive_gossip_topic("have_chunk").expect("have_chunk topic derivation"),
    )
}

// ── Public config types ───────────────────────────────────────────────────────

/// Per-folder configuration passed to [`spawn_p2p`].
pub struct FolderConfig {
    /// Root path of the folder on disk.
    pub root_path: PathBuf,
    /// The folder secret (any tier that holds the symmetric key — A or B).
    pub secret: Secret,
    /// Optional persistent store for `SignedMeta` records.
    ///
    /// When `Some`, the p2p layer will:
    /// - Request unknown revisions on `HaveMeta` (MetaUploader, §2.5)
    /// - Serve known revisions on `MetaRequest` (MetaDownloader, §2.5)
    /// - Store and verify incoming `MetaReply` records (§2.5)
    ///
    /// When `None`, all meta sync operations are skipped.
    pub meta_store: Option<Arc<SignedMetaStorage>>,
    /// Optional store for `DataStream` and `ChunkMetadata` messages.
    /// Required for §2.8 Chunk uploader to resolve `ct_hash` to `ChunkMetadata`.
    pub dss: Option<Arc<DataStreamStorage>>,
    /// Optional chunk provider for serving blocks to peers (§2.8).
    /// Typically an `OpenStorage` or `ChainStorage` wrapping multiple tiers.
    pub chunk_store: Option<Arc<dyn ChunkProvider>>,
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
    /// Query whether all authenticated peers for a folder advertise both
    /// `CAP_TIME_TRUSTED` and `CAP_MTIME_PRECISE` (needed for LWT resolution).
    GetAllPeersLwtCapable {
        folder_id: Vec<u8>,
        reply: oneshot::Sender<bool>,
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
    /// Send a `BlockRequest` to `peer_id` via the sync protocol (§2.7).
    SendBlockRequest {
        peer_id: PeerId,
        folder_id: Vec<u8>,
        ct_hashes: Vec<Vec<u8>>,
    },
    /// Send a push `BlockReply` to `peer_id` via the sync protocol (§3.8c).
    SendPushBlockReply {
        peer_id: PeerId,
        folder_id: Vec<u8>,
        reply: BlockReply,
    },
    /// Register the Downloader command channel for a folder.
    ///
    /// Called by the bucket after its Downloader is spawned so the P2P layer
    /// can forward `HaveChunk` announcements and `BlockReply` messages to it.
    RegisterDownloader {
        folder_id: Vec<u8>,
        tx: mpsc::Sender<DownloaderCmd>,
    },
    /// Register the Uploader stores for a folder (§2.8).
    ///
    /// Called by the bucket after its stores are opened so the P2P layer can
    /// serve `BlockRequest` messages using the local filesystem.
    RegisterUploader {
        folder_id: Vec<u8>,
        dss: Arc<DataStreamStorage>,
        chunk_store: Arc<dyn ChunkProvider>,
        enc_storage: Option<Arc<EncStorage>>,
    },
    /// Send a `SyncResponse` back to a peer in response to a background request (§2.8).
    SendSyncResponse {
        channel: request_response::ResponseChannel<SyncResponse>,
        response: SyncResponse,
    },
    /// Register the bucket command channel for a folder so MetaReply can trigger assembly.
    RegisterBucket {
        folder_id: Vec<u8>,
        tx: mpsc::Sender<BucketCmd>,
    },
    /// Register the SignedMetaStorage for a folder (for late binding after spawn_bucket).
    RegisterMetaStore {
        folder_id: Vec<u8>,
        store: Arc<SignedMetaStorage>,
    },
    /// Send a `ChokeSignal` to `peer_id` for `folder_id` (§2.9).
    ChokePeer { folder_id: Vec<u8>, peer_id: PeerId },
    /// Send an `UnchokeSignal` to `peer_id` for `folder_id` (§2.9).
    UnchokePeer { folder_id: Vec<u8>, peer_id: PeerId },
    /// Send an `InterestedSignal` or `NotInterestedSignal` to `peer_id` (§2.9).
    SetInterested { folder_id: Vec<u8>, peer_id: PeerId, interested: bool },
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

    /// Return `true` when all authenticated peers for `folder_id` advertise
    /// both `CAP_TIME_TRUSTED` and `CAP_MTIME_PRECISE`.
    pub async fn all_peers_lwt_capable(&self, folder_id: Vec<u8>) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(P2PCmd::GetAllPeersLwtCapable { folder_id, reply: tx }).await;
        rx.await.unwrap_or(false)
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

    /// Return a clone of the command sender for use by other tasks (e.g. Downloader).
    pub fn cmd_tx(&self) -> mpsc::Sender<P2PCmd> {
        self.cmd_tx.clone()
    }

    /// Send a `ChokeSignal` to `peer_id` for `folder_id` (§2.9).
    pub async fn choke_peer(&self, folder_id: Vec<u8>, peer_id: PeerId) {
        let _ = self.cmd_tx.send(P2PCmd::ChokePeer { folder_id, peer_id }).await;
    }

    /// Send an `UnchokeSignal` to `peer_id` for `folder_id` (§2.9).
    pub async fn unchoke_peer(&self, folder_id: Vec<u8>, peer_id: PeerId) {
        let _ = self.cmd_tx.send(P2PCmd::UnchokePeer { folder_id, peer_id }).await;
    }

    /// Send an `InterestedSignal` or `NotInterestedSignal` to `peer_id` (§2.9).
    pub async fn set_interested(&self, folder_id: Vec<u8>, peer_id: PeerId, interested: bool) {
        let _ = self.cmd_tx.send(P2PCmd::SetInterested { folder_id, peer_id, interested }).await;
    }
}

// ── Swarm behaviour ───────────────────────────────────────────────────────────

#[derive(NetworkBehaviour)]
struct NodeBehaviour {
    mdns: mdns::tokio::Behaviour,
    gossipsub: gossipsub::Behaviour,
    identify: identify::Behaviour,
    handshake: request_response::Behaviour<HandshakeCodec>,
    sync: request_response::Behaviour<SyncCodec>,
    pex: request_response::Behaviour<PexCodec>,
}

impl NodeBehaviour {
    fn new(key: &Keypair) -> Self {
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

// ── Per-folder state ──────────────────────────────────────────────────────────

/// Per-peer choke/interest state for a single folder (§2.9).
///
/// Default: not choking (willing to serve), interested (want data).
/// `peer_choking` starts false — we assume peers are willing to serve until
/// they send an explicit `ChokeSignal`.
#[derive(Clone, Copy)]
struct PeerChokeState {
    /// We are blocking uploads to this peer.
    am_choking: bool,
    /// We want chunks from this peer.
    am_interested: bool,
    /// This peer is blocking uploads to us.
    peer_choking: bool,
    /// This peer wants chunks from us.
    peer_interested: bool,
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

struct FolderState {
    #[allow(dead_code)]
    root_path: PathBuf,
    secret: Secret,
    folder_id: Vec<u8>,
    authenticated_peers: HashSet<PeerId>,
    /// Capability bitfield (`CAP_*`) advertised by each authenticated peer.
    peer_caps: HashMap<PeerId, u32>,
    /// TopicHash for the `have_meta/{folder_id_hex}` gossipsub topic.
    have_meta_topic: gossipsub::TopicHash,
    /// TopicHash for the `have_chunk/{folder_id_hex}` gossipsub topic.
    have_chunk_topic: gossipsub::TopicHash,
    /// Persistent store for received and locally indexed `SignedMeta` records.
    meta_store: Option<Arc<SignedMetaStorage>>,
    /// Store for `DataStream` and `ChunkMetadata` records (§2.8).
    dss: Option<Arc<DataStreamStorage>>,
    /// Chunk provider for serving blocks to peers (§2.8).
    chunk_store: Option<Arc<dyn ChunkProvider>>,
    /// Optional ciphertext tier for direct uploader access.
    enc_storage: Option<Arc<EncStorage>>,
    /// Channel to the folder's Downloader task (§2.7).  `None` until
    /// `P2PCmd::RegisterDownloader` is received from the bucket.
    downloader_tx: Option<mpsc::Sender<DownloaderCmd>>,
    /// Channel to the folder's Bucket task — used to forward verified MetaReply
    /// as `BucketCmd::ApplyRemoteMeta` (§2.9 milestone).
    bucket_cmd_tx: Option<mpsc::Sender<BucketCmd>>,
    /// Per-peer choke/interest state (§2.9).
    peer_choke: HashMap<PeerId, PeerChokeState>,
    /// HaveMeta messages that arrived before meta_store was registered; replayed
    /// once RegisterMetaStore is processed.
    pending_have_meta: Vec<(PeerId, HaveMeta)>,
}

impl FolderState {
    /// Return `true` when every authenticated peer advertises both
    /// `CAP_TIME_TRUSTED` and `CAP_MTIME_PRECISE`, enabling last-write-wins
    /// conflict resolution (§2.6).
    fn all_peers_lwt_capable(&self) -> bool {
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

struct SwarmState {
    local_peer_id: PeerId,
    folders: HashMap<Vec<u8>, FolderState>,
    listen_addrs: Vec<Multiaddr>,
    /// Reverse index: gossipsub TopicHash → folder_id for fast message routing.
    topic_index: HashMap<gossipsub::TopicHash, Vec<u8>>,
    /// Maps outstanding `BlockRequest` OutboundRequestIds to `(peer_id, folder_id, ct_hashes)`
    /// so that `OutboundFailure` can forward `BlockFailed` to the correct Downloader.
    pending_block_reqs: HashMap<request_response::OutboundRequestId, (PeerId, Vec<u8>, Vec<Vec<u8>>)>,
    peer_book: PeerBook,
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
            let hmt = have_meta_topic(&fc.secret);
            let hct = have_chunk_topic(&fc.secret);
            let state = FolderState {
                root_path: fc.root_path.clone(),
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

    // Subscribe to gossipsub topics for each folder.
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
                    match cmd {
                        Some(P2PCmd::Dial(addr)) => {
                            if let Err(e) = swarm.dial(addr.clone()) {
                                warn!("Dial {addr} failed: {e}");
                            }
                        }
                        Some(P2PCmd::GetListenAddrs(reply)) => {
                            let state_guard = state_for_task.lock().await;
                            let _ = reply.send(state_guard.listen_addrs.clone());
                        }
                        Some(P2PCmd::GetAuthPeers { folder_id, reply }) => {
                            let state_guard = state_for_task.lock().await;
                            let peers = state_guard.folders
                                .get(&folder_id)
                                .map(|f| f.authenticated_peers.clone())
                                .unwrap_or_default();
                            let _ = reply.send(peers);
                        }
                        Some(P2PCmd::GetAllPeersLwtCapable { folder_id, reply }) => {
                            let state_guard = state_for_task.lock().await;
                            let capable = state_guard.folders
                                .get(&folder_id)
                                .map(|f| f.all_peers_lwt_capable())
                                .unwrap_or(false);
                            let _ = reply.send(capable);
                        }
                        Some(P2PCmd::PublishHaveMeta { folder_id, path_revision, bitfield }) => {
                            let state_guard = state_for_task.lock().await;
                            publish_have_meta(
                                &mut swarm,
                                &state_guard,
                                &folder_id,
                                path_revision,
                                bitfield,
                            );
                        }
                        Some(P2PCmd::PublishHaveChunk { folder_id, ct_hash }) => {
                            let state_guard = state_for_task.lock().await;
                            publish_have_chunk(&mut swarm, &state_guard, &folder_id, ct_hash);
                        }
                        Some(P2PCmd::SendBlockRequest { peer_id, folder_id, ct_hashes }) => {
                            let mut state_guard = state_for_task.lock().await;
                            // §2.9: do not send block requests to a peer that is choking us.
                            let peer_choking = state_guard
                                .folders
                                .get(&folder_id)
                                .and_then(|fs| fs.peer_choke.get(&peer_id))
                                .map(|s| s.peer_choking)
                                .unwrap_or(false);
                            if peer_choking {
                                debug!(
                                    "SendBlockRequest: peer {} is choking us for folder {} — dropping {} hashes",
                                    peer_id,
                                    hex::encode(&folder_id),
                                    ct_hashes.len(),
                                );
                                // Notify Downloader so it can re-queue.
                                if let Some(fs) = state_guard.folders.get(&folder_id) {
                                    if let Some(tx) = &fs.downloader_tx {
                                        for ct_hash in ct_hashes {
                                            let _ = tx.try_send(DownloaderCmd::BlockFailed {
                                                peer_id,
                                                ct_hash,
                                            });
                                        }
                                    }
                                }
                            } else {
                                let req = SyncRequest {
                                    folder_id: folder_id.clone(),
                                    request: Some(sync_request::Request::BlockRequest(BlockRequest {
                                        chunks: ct_hashes.iter().map(|h| librevault_core::proto::BlockRequestItem {
                                            ct_hash: h.clone(),
                                            offset: 0,
                                            size: 0,
                                        }).collect(),
                                    })),
                                };
                                let req_id = swarm.behaviour_mut().sync.send_request(&peer_id, req);
                                state_guard.pending_block_reqs.insert(req_id, (peer_id, folder_id, ct_hashes));
                            }
                        }
                        Some(P2PCmd::SendPushBlockReply { peer_id, folder_id, reply }) => {
                            let req = SyncRequest {
                                folder_id,
                                request: Some(sync_request::Request::BlockReply(reply)),
                            };
                            swarm.behaviour_mut().sync.send_request(&peer_id, req);
                        }
                        Some(P2PCmd::RegisterDownloader { folder_id, tx }) => {
                            let mut state_guard = state_for_task.lock().await;
                            if let Some(fs) = state_guard.folders.get_mut(&folder_id) {
                                debug!(
                                    "RegisterDownloader for folder {}",
                                    hex::encode(&folder_id),
                                );
                                fs.downloader_tx = Some(tx);
                            } else {
                                warn!(
                                    "RegisterDownloader: unknown folder {}",
                                    hex::encode(&folder_id),
                                );
                            }
                        }
                        Some(P2PCmd::RegisterUploader { folder_id, dss, chunk_store, enc_storage }) => {
                            let mut state_guard = state_for_task.lock().await;
                            if let Some(fs) = state_guard.folders.get_mut(&folder_id) {
                                debug!(
                                    "RegisterUploader for folder {}",
                                    hex::encode(&folder_id),
                                );
                                fs.dss = Some(dss);
                                fs.chunk_store = Some(chunk_store);
                                fs.enc_storage = enc_storage;
                            } else {
                                warn!(
                                    "RegisterUploader: unknown folder {}",
                                    hex::encode(&folder_id),
                                );
                            }
                        }
                        Some(P2PCmd::RegisterBucket { folder_id, tx }) => {
                            let mut state_guard = state_for_task.lock().await;
                            if let Some(fs) = state_guard.folders.get_mut(&folder_id) {
                                debug!("RegisterBucket for folder {}", hex::encode(&folder_id));
                                fs.bucket_cmd_tx = Some(tx);
                            } else {
                                warn!("RegisterBucket: unknown folder {}", hex::encode(&folder_id));
                            }
                        }
                        Some(P2PCmd::RegisterMetaStore { folder_id, store }) => {
                            let pending = {
                                let mut state_guard = state_for_task.lock().await;
                                if let Some(fs) = state_guard.folders.get_mut(&folder_id) {
                                    debug!("RegisterMetaStore for folder {}", hex::encode(&folder_id));
                                    fs.meta_store = Some(store);
                                    std::mem::take(&mut fs.pending_have_meta)
                                } else {
                                    warn!("RegisterMetaStore: unknown folder {}", hex::encode(&folder_id));
                                    vec![]
                                }
                            };
                            if !pending.is_empty() {
                                debug!("RegisterMetaStore: replaying {} buffered HaveMeta message(s)", pending.len());
                                let mut state_guard = state_for_task.lock().await;
                                for (source, hm) in pending {
                                    on_have_meta(&mut swarm, &mut state_guard, &folder_id, source, source, hm);
                                }
                            }
                        }
                        Some(P2PCmd::SendSyncResponse { channel, response }) => {
                            let _ = swarm.behaviour_mut().sync.send_response(channel, response);
                        }
                        Some(P2PCmd::ChokePeer { folder_id, peer_id }) => {
                            let mut sg = state_for_task.lock().await;
                            send_choke_signal(&mut swarm, &mut sg, &folder_id, &peer_id, true);
                        }
                        Some(P2PCmd::UnchokePeer { folder_id, peer_id }) => {
                            let mut sg = state_for_task.lock().await;
                            send_choke_signal(&mut swarm, &mut sg, &folder_id, &peer_id, false);
                        }
                        Some(P2PCmd::SetInterested { folder_id, peer_id, interested }) => {
                            let mut sg = state_for_task.lock().await;
                            send_interest_signal(&mut swarm, &mut sg, &folder_id, &peer_id, interested);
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
    state_arc: Arc<tokio::sync::Mutex<SwarmState>>,
    event: SwarmEvent<NodeBehaviourEvent>,
    cmd_tx: &mpsc::Sender<P2PCmd>,
) {
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            info!("Listening on {address}");
            state.listen_addrs.push(address);
        }

        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            info!("Connected to {peer_id}");
            initiate_handshakes(swarm, state, peer_id);
            // Trigger PEX: request peer list from the newly connected peer.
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
            handle_sync_event(swarm, state, state_arc, ev, cmd_tx);
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Pex(ev)) => {
            handle_pex_event(swarm, state, ev);
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Gossipsub(ev)) => {
            handle_gossipsub_event(swarm, state, ev);
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
            debug!("Identify: received info from {peer_id}");
            state.peer_book.merge(peer_id, info.listen_addrs);
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Mdns(mdns::Event::Discovered(peers))) => {
            // Collect all addresses per peer, then dial with all of them so libp2p
            // tries each in order — avoids failures when the batch includes stale
            // addresses from previous daemon runs.
            let mut peer_addrs: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
            for (peer_id, addr) in peers {
                peer_addrs.entry(peer_id).or_default().push(addr);
            }
            for (peer_id, addrs) in peer_addrs {
                if !swarm.is_connected(&peer_id) {
                    info!("mDNS: dialing {peer_id} with {} address(es)", addrs.len());
                    let opts = DialOpts::peer_id(peer_id)
                        .addresses(addrs)
                        .condition(PeerCondition::Disconnected)
                        .build();
                    if let Err(e) = swarm.dial(opts) {
                        warn!("mDNS dial error: {e}");
                    }
                }
            }
        }

        SwarmEvent::Behaviour(NodeBehaviourEvent::Mdns(mdns::Event::Expired(peers))) => {
            for (peer_id, _) in peers {
                debug!("mDNS: peer {peer_id} expired");
            }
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
            // time_trusted and mtime_precise are hardcoded true for the test bench.
            capabilities: capabilities_for(&folder.secret, true, true),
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

    // Re-announce our full state so a late-joining peer can catch up.
    announce_all_known_meta(swarm, state, &request.folder_id);
}

/// Verify the handshake reply received by the initiator.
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

    let folder_id = response.folder_id.clone();
    folder.peer_caps.insert(peer, response.capabilities);
    folder.authenticated_peers.insert(peer);
    folder.peer_choke.entry(peer).or_default();
    info!(
        "Peer {peer} admitted to folder {} (initiator) caps={:#x}",
        hex::encode(&folder_id),
        response.capabilities
    );

    // Re-announce our full state so a late-joining peer can catch up.
    announce_all_known_meta(swarm, state, &folder_id);
}

// ── Gossipsub event handler (§2.4 / §2.5) ────────────────────────────────────

fn handle_gossipsub_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    event: gossipsub::Event,
) {
    match event {
        gossipsub::Event::Message { propagation_source, message, .. } => {
            on_gossipsub_message(swarm, state, propagation_source, message);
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

fn on_gossipsub_message(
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

/// Handle a `HaveMeta` announcement: request the revision if we don't have it (§2.5).
fn on_have_meta(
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
        // meta_store not yet registered — buffer for replay after RegisterMetaStore
        debug!("[p2p] meta_store not ready, buffering HaveMeta path_id={}", hex::encode(&rev.path_id));
        folder.pending_have_meta.push((source, HaveMeta { revision: Some(rev), bitfield: hm.bitfield }));
        return;
    }

    let meta_store = match &folder.meta_store {
        Some(s) => s,
        None => unreachable!(),
    };

    if meta_store.has(&rev.path_id, rev.revision) {
        info!(
            "[p2p] Already have revision path_id={} revision={} — skipping MetaRequest",
            hex::encode(&rev.path_id),
            rev.revision
        );
        return;
    }

    // Prefer requesting from the original source; fall back to the peer that
    // forwarded the message to us if source is not directly connected.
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

// ── Gossipsub publish helpers (§2.4) ─────────────────────────────────────────

/// Publish gossipsub `HaveMeta` for every entry in the folder's `meta_store`.
///
/// Called right after a peer is admitted so it can catch up with files that
/// were indexed before the connection was established.  With the 1-second
/// gossipsub heartbeat the new peer joins our mesh within ~1 s and will
/// receive these announcements via IHAVE/IWANT within ~2 s.
fn announce_all_known_meta(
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

// ── Sync protocol event handler (§2.5) ───────────────────────────────────────

/// Handle incoming sync protocol events.
///
/// Auth rule: only authenticated peers may exchange metadata or blocks.
/// Requests from unauthenticated peers are silently dropped; the substream
/// closes and the requester receives `OutboundFailure`.
fn handle_sync_event(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    state_arc: Arc<tokio::sync::Mutex<SwarmState>>,
    event: request_response::Event<SyncRequest, SyncResponse>,
    cmd_tx: &mpsc::Sender<P2PCmd>,
) {
    match event {
        request_response::Event::Message {
            peer,
            message: request_response::Message::Request { request, channel, .. },
            ..
        } => {
            let folder_id = request.folder_id.clone();
            let authenticated = state
                .folders
                .get(folder_id.as_slice())
                .map(|f| f.authenticated_peers.contains(&peer))
                .unwrap_or(false);

            if !authenticated {
                warn!(
                    "Sync request from unauthenticated peer {peer} for folder {} — dropping",
                    hex::encode(&folder_id)
                );
                // ResponseChannel is dropped here; substream closes.
                return;
            }

            match request.request {
                Some(sync_request::Request::MetaRequest(meta_req)) => {
                    on_meta_request(swarm, state, peer, &folder_id, meta_req, channel);
                }
                Some(sync_request::Request::BlockRequest(block_req)) => {
                    let cmd_tx = cmd_tx.clone();
                    tokio::spawn(on_block_request(state_arc, peer, folder_id, block_req, channel, cmd_tx));
                }
                Some(sync_request::Request::BlockReply(block_reply)) => {
                    // ack — empty SyncResponse
                    let ack = SyncResponse { folder_id: folder_id.clone(), response: None };
                    let _ = swarm.behaviour_mut().sync.send_response(channel, ack);

                    debug!(
                        "BlockReply (push) from {peer} for folder {} chunks={}",
                        hex::encode(&folder_id),
                        block_reply.chunks.len(),
                    );
                    if let Some(fs) = state.folders.get(&folder_id) {
                        if let Some(tx) = &fs.downloader_tx {
                            for chunk in block_reply.chunks {
                                let _ = tx.try_send(DownloaderCmd::BlockReceived {
                                    folder_id: folder_id.clone(),
                                    peer_id: peer,
                                    ct_hash: chunk.ct_hash,
                                    data: chunk.data,
                                });
                            }
                        }
                    }
                }
                Some(sync_request::Request::Choke(_)) => {
                    let ack = SyncResponse { folder_id: folder_id.clone(), response: None };
                    let _ = swarm.behaviour_mut().sync.send_response(channel, ack);
                    on_choke_signal(state, peer, &folder_id, true);
                }
                Some(sync_request::Request::Unchoke(_)) => {
                    let ack = SyncResponse { folder_id: folder_id.clone(), response: None };
                    let _ = swarm.behaviour_mut().sync.send_response(channel, ack);
                    on_choke_signal(state, peer, &folder_id, false);
                }
                Some(sync_request::Request::Interested(_)) => {
                    let ack = SyncResponse { folder_id: folder_id.clone(), response: None };
                    let _ = swarm.behaviour_mut().sync.send_response(channel, ack);
                    on_interest_signal(state, peer, &folder_id, true);
                }
                Some(sync_request::Request::NotInterested(_)) => {
                    let ack = SyncResponse { folder_id: folder_id.clone(), response: None };
                    let _ = swarm.behaviour_mut().sync.send_response(channel, ack);
                    on_interest_signal(state, peer, &folder_id, false);
                }
                None => {
                    warn!("Empty SyncRequest from {peer} for folder {}", hex::encode(&folder_id));
                }
            }
        }

        request_response::Event::Message {
            peer,
            message: request_response::Message::Response { response, .. },
            ..
        } => {
            let folder_id = response.folder_id.clone();
            let authenticated = state
                .folders
                .get(folder_id.as_slice())
                .map(|f| f.authenticated_peers.contains(&peer))
                .unwrap_or(false);

            if !authenticated {
                warn!(
                    "Sync response from unauthenticated peer {peer} for folder {} — dropping",
                    hex::encode(&folder_id)
                );
                return;
            }

            match response.response {
                Some(sync_response::Response::MetaReply(meta_reply)) => {
                    on_meta_reply(state, peer, &folder_id, meta_reply);
                }
None => {
                    debug!("Empty SyncResponse (ack) from {peer} for folder {}", hex::encode(&folder_id));
                }
            }
        }

        request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
            warn!("Sync send failure to {peer}: {error}");
            // If this was a BlockRequest, notify the Downloader so it can re-queue.
            if let Some((fail_peer, folder_id, ct_hashes)) = state.pending_block_reqs.remove(&request_id) {
                if let Some(fs) = state.folders.get(&folder_id) {
                    if let Some(tx) = &fs.downloader_tx {
                        for ct_hash in ct_hashes {
                            let _ = tx.try_send(DownloaderCmd::BlockFailed {
                                peer_id: fail_peer,
                                ct_hash,
                            });
                        }
                    }
                }
            }
        }

        request_response::Event::InboundFailure { peer, error, .. } => {
            warn!("Sync receive failure from {peer}: {error}");
        }

        request_response::Event::ResponseSent { .. } => {}
    }
}

/// Respond to a `BlockRequest` with a `BlockReply` containing the encrypted chunk (§2.8).
///
/// This is a background task because chunk retrieval from disk is async.
/// The channel is **always** consumed — a `None` response signals "not available"
/// and prevents the requester from treating a dropped channel as a retryable EOF.
async fn on_block_request(
    state: Arc<tokio::sync::Mutex<SwarmState>>,
    peer: PeerId,
    folder_id: Vec<u8>,
    block_req: BlockRequest,
    channel: request_response::ResponseChannel<SyncResponse>,
    cmd_tx: mpsc::Sender<P2PCmd>,
) {
    // §3.8c: ACK immediately. request_response requires exactly one send_response.
    let ack = SyncResponse {
        folder_id: folder_id.clone(),
        response: None,
    };
    let _ = cmd_tx.send(P2PCmd::SendSyncResponse { channel, response: ack }).await;

    debug!(
        "Processing BlockRequest batch of {} chunks from {peer} for folder {}",
        block_req.chunks.len(),
        hex::encode(&folder_id),
    );

    // Build replies in sub-batches and flush after each one.
    // Flushing every SUB_BATCH chunks bounds the time between the requester
    // receiving the first data and the last, preventing the downloader's
    // REQUEST_TIMEOUT from firing on a slow (e.g. debug-mode) uploader.
    const SUB_BATCH: usize = 16;
    let mut reply_chunks: Vec<BlockReplyItem> = Vec::with_capacity(SUB_BATCH);
    for item in block_req.chunks {
        if let Some(chunk) = build_block_reply(&state, &peer, &folder_id, &item.ct_hash, item.offset, item.size).await {
            reply_chunks.push(chunk);
            if reply_chunks.len() >= SUB_BATCH {
                let _ = cmd_tx.send(P2PCmd::SendPushBlockReply {
                    peer_id: peer,
                    folder_id: folder_id.clone(),
                    reply: BlockReply { chunks: std::mem::take(&mut reply_chunks) },
                }).await;
            }
        }
    }
    if !reply_chunks.is_empty() {
        let _ = cmd_tx.send(P2PCmd::SendPushBlockReply {
            peer_id: peer,
            folder_id,
            reply: BlockReply { chunks: reply_chunks },
        }).await;
    }
}

/// Inner fallible logic for `on_block_request`. Returns `Some(BlockReplyItem)` on success,
/// `None` when the chunk is unavailable or the request should be denied.
async fn build_block_reply(
    state: &Arc<tokio::sync::Mutex<SwarmState>>,
    peer: &PeerId,
    folder_id: &[u8],
    ct_hash_bytes: &[u8],
    offset: u32,
    _size: u32, // size=0 means full chunk; currently only full chunks supported.
) -> Option<BlockReplyItem> {
    let ct_hash = ReferenceHash { multihash: ct_hash_bytes.to_vec() };

    // 1. Resolve ct_hash → ChunkMetadata and clone everything needed for async work.
    //    The lock is released before any I/O so the swarm event loop is not stalled.
    let (chunk_md_refh, chunk_md, chunk_store, enc_storage, enc_key) = {
        let state_guard = state.lock().await;
        let folder = state_guard.folders.get(folder_id)?;

        if !folder.authenticated_peers.contains(peer) {
            warn!(
                "BlockRequest from unauthenticated peer {} for folder {} — denying",
                peer,
                hex::encode(folder_id),
            );
            return None;
        }

        // §2.9: do not serve a peer we are choking.
        if folder.peer_choke.get(peer).map(|s| s.am_choking).unwrap_or(false) {
            debug!(
                "on_block_request: we are choking peer {} for folder {} — denying",
                peer,
                hex::encode(folder_id),
            );
            return None;
        }

        let dss = folder.dss.as_ref()?;
        let chunk_store = folder.chunk_store.as_ref()?.clone();
        let enc_storage = folder.enc_storage.clone();

        let chunk_md_refh = dss.resolve_chunk_md_by_ct_hash(&ct_hash)?;
        let chunk_md = dss.get_chunk_md(&chunk_md_refh)?;

        let enc_key = match folder.secret.get_symmetric_key() {
            Ok(k) => k.to_vec(),
            Err(e) => {
                warn!("on_block_request: cannot derive symmetric key: {e:?}");
                return None;
            }
        };

        (chunk_md_refh, chunk_md, chunk_store, enc_storage, enc_key)
        // state_guard dropped here — lock released before any async I/O
    };

    // 2. Try ciphertext tier first — eliminates decryption + re-encryption.
    if let Ok(Some(ciphertext)) = chunk_store.get_ciphertext(&chunk_md_refh).await {
        return Some(BlockReplyItem {
            ct_hash: ct_hash_bytes.to_vec(),
            offset,
            data: ciphertext,
        });
    }

    let enc_meta = chunk_md.encryption_metadata.or_else(|| {
        warn!(
            "on_block_request: ChunkMetadata missing encryption_metadata for ct_hash {}",
            hex::encode(ct_hash_bytes)
        );
        None
    })?;

    // 3. Fallback: Retrieve plaintext from storage (async disk I/O, no lock held).
    let result = match chunk_store.get(&chunk_md_refh, None).await {
        Ok(r) => r,
        Err(e) => {
            debug!(
                "on_block_request: chunk {} not available in storage: {e:?}",
                hex::encode(ct_hash_bytes)
            );
            return None;
        }
    };

    // 4. Re-encrypt to reproduce the ciphertext matching ct_hash.
    let enc_data = EncryptedData::encrypt(&result.chunk, &enc_key, enc_meta);

    let actual_ct_hash = ReferenceHash::from_serialized(&enc_data.ciphertext);
    if actual_ct_hash != ct_hash {
        warn!(
            "on_block_request: ct_hash mismatch on re-encrypt for folder {}",
            hex::encode(folder_id)
        );
        return None;
    }

    // 5. Cache result in EncStorage so the next request is served directly.
    if let Some(enc) = enc_storage {
        let _ = enc.put_raw(&chunk_md_refh, enc_data.clone()).await;
    }

    Some(BlockReplyItem {
        ct_hash: ct_hash_bytes.to_vec(),
        offset,
        data: enc_data.ciphertext,
    })
}

/// Respond to a `MetaRequest` with a `MetaReply` containing the stored `SignedMeta` (§2.5).
fn on_meta_request(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    peer: PeerId,
    folder_id: &[u8],
    meta_req: MetaRequest,
    channel: request_response::ResponseChannel<SyncResponse>,
) {
    let folder = match state.folders.get(folder_id) {
        Some(f) => f,
        None => {
            warn!("MetaRequest from {peer} for unknown folder {}", hex::encode(folder_id));
            return;
        }
    };

    let meta_store = match &folder.meta_store {
        Some(s) => s,
        None => {
            warn!("on_meta_request: meta_store is None for folder {} — RegisterMetaStore not yet processed?", hex::encode(folder_id));
            return;
        }
    };

    let rev = match meta_req.revision {
        Some(r) => r,
        None => {
            warn!("MetaRequest from {peer} missing revision");
            return;
        }
    };

    debug!(
        "on_meta_request: peer={peer} folder={} path_id={} revision={}",
        hex::encode(folder_id),
        hex::encode(&rev.path_id),
        rev.revision,
    );

    let signed_meta = match meta_store.get(&rev.path_id, rev.revision) {
        Some(sm) => sm,
        None => {
            warn!(
                "on_meta_request: MISS — path_id={} revision={} not in store for folder {}",
                hex::encode(&rev.path_id),
                rev.revision,
                hex::encode(folder_id),
            );
            return;
        }
    };

    // Decode the ObjectMetadata to look up the DataStream + ChunkMDs.
    let (datastream, chunk_mds) = if let Ok(obj) = ObjectMetadata::decode(signed_meta.meta.as_slice()) {
        if let Some(librevault_core::proto::object_metadata::Content::StreamRef(stream_ref)) = &obj.content {
            if let Some(dss) = &folder.dss {
                let ds = dss.get_entity(stream_ref);
                let cms: Vec<ChunkMetadata> = ds.as_ref().map(|d: &DataStream| {
                    d.chunk_md.iter().filter_map(|refh| dss.get_chunk_md(refh)).collect()
                }).unwrap_or_default();
                (ds, cms)
            } else {
                (None, vec![])
            }
        } else {
            (None, vec![])
        }
    } else {
        (None, vec![])
    };

    let response = SyncResponse {
        folder_id: folder_id.to_vec(),
        response: Some(sync_response::Response::MetaReply(MetaReply {
            smeta: Some(signed_meta),
            bitfield: vec![],
            datastream,
            chunk_mds,
        })),
    };

    if swarm.behaviour_mut().sync.send_response(channel, response).is_err() {
        warn!("Failed to send MetaReply to {peer}");
    } else {
        debug!(
            "Sent MetaReply to {peer} for folder {} revision {:?}",
            hex::encode(folder_id), rev
        );
    }
}

// ── Choke / unchoke / interest (§2.9) ────────────────────────────────────────

/// Send a `ChokeSignal` (choke=true) or `UnchokeSignal` (choke=false) to `peer_id`.
///
/// Updates `am_choking` state and sends the wire signal only on a state change.
fn send_choke_signal(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    folder_id: &[u8],
    peer_id: &PeerId,
    choke: bool,
) {
    let folder = match state.folders.get_mut(folder_id) {
        Some(f) => f,
        None => return,
    };
    if !folder.authenticated_peers.contains(peer_id) {
        return;
    }
    let entry = folder.peer_choke.entry(*peer_id).or_default();
    if entry.am_choking == choke {
        return; // No state change — suppress duplicate signal.
    }
    entry.am_choking = choke;

    let req = SyncRequest {
        folder_id: folder_id.to_vec(),
        request: Some(if choke {
            sync_request::Request::Choke(ChokeSignal {})
        } else {
            sync_request::Request::Unchoke(UnchokeSignal {})
        }),
    };
    swarm.behaviour_mut().sync.send_request(peer_id, req);
    debug!(
        "Sent {} to peer {} for folder {}",
        if choke { "ChokeSignal" } else { "UnchokeSignal" },
        peer_id,
        hex::encode(folder_id),
    );
}

/// Send an `InterestedSignal` or `NotInterestedSignal` to `peer_id`.
///
/// Updates `am_interested` state and sends the wire signal only on a state change.
fn send_interest_signal(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &mut SwarmState,
    folder_id: &[u8],
    peer_id: &PeerId,
    interested: bool,
) {
    let folder = match state.folders.get_mut(folder_id) {
        Some(f) => f,
        None => return,
    };
    if !folder.authenticated_peers.contains(peer_id) {
        return;
    }
    let entry = folder.peer_choke.entry(*peer_id).or_default();
    if entry.am_interested == interested {
        return; // No state change — suppress duplicate signal.
    }
    entry.am_interested = interested;

    let req = SyncRequest {
        folder_id: folder_id.to_vec(),
        request: Some(if interested {
            sync_request::Request::Interested(InterestedSignal {})
        } else {
            sync_request::Request::NotInterested(NotInterestedSignal {})
        }),
    };
    swarm.behaviour_mut().sync.send_request(peer_id, req);
    debug!(
        "Sent {} to peer {} for folder {}",
        if interested { "InterestedSignal" } else { "NotInterestedSignal" },
        peer_id,
        hex::encode(folder_id),
    );
}

/// Handle an incoming `ChokeSignal` or `UnchokeSignal` from `peer`.
///
/// Updates `peer_choking` state and notifies the Downloader so it can
/// cancel in-flight requests (choke) or re-schedule requests (unchoke).
/// The caller is responsible for sending the empty `SyncResponse` ACK.
fn on_choke_signal(
    state: &mut SwarmState,
    peer: PeerId,
    folder_id: &[u8],
    choking: bool,
) {
    let folder = match state.folders.get_mut(folder_id) {
        Some(f) => f,
        None => return,
    };
    if !folder.authenticated_peers.contains(&peer) {
        return;
    }

    let entry = folder.peer_choke.entry(peer).or_default();
    if entry.peer_choking == choking {
        return; // Duplicate — ignore.
    }
    entry.peer_choking = choking;

    let downloader_tx = folder.downloader_tx.clone();
    if let Some(tx) = downloader_tx {
        let cmd = if choking {
            debug!("Peer {} choked us for folder {}", peer, hex::encode(folder_id));
            DownloaderCmd::PeerChoked { peer_id: peer }
        } else {
            debug!("Peer {} unchoked us for folder {}", peer, hex::encode(folder_id));
            DownloaderCmd::PeerUnchoked { peer_id: peer }
        };
        let _ = tx.try_send(cmd);
    }
}

/// Handle an incoming `InterestedSignal` or `NotInterestedSignal` from `peer`.
///
/// Updates `peer_interested` state.  Future choke-decision logic can use this
/// to decide whether to unchoke the peer.
/// The caller is responsible for sending the empty `SyncResponse` ACK.
fn on_interest_signal(
    state: &mut SwarmState,
    peer: PeerId,
    folder_id: &[u8],
    interested: bool,
) {
    let folder = match state.folders.get_mut(folder_id) {
        Some(f) => f,
        None => return,
    };
    if !folder.authenticated_peers.contains(&peer) {
        return;
    }
    let entry = folder.peer_choke.entry(peer).or_default();
    entry.peer_interested = interested;
    debug!(
        "Peer {} is {} in folder {}",
        peer,
        if interested { "interested" } else { "not interested" },
        hex::encode(folder_id),
    );
}

/// Process an incoming `MetaReply`: verify signature and store (§2.5, Rule 3).
fn on_meta_reply(
    state: &SwarmState,
    peer: PeerId,
    folder_id: &[u8],
    meta_reply: MetaReply,
) {
    let folder = match state.folders.get(folder_id) {
        Some(f) => f,
        None => {
            warn!("MetaReply from {peer} for unknown folder {}", hex::encode(folder_id));
            return;
        }
    };

    let meta_store = match &folder.meta_store {
        Some(s) => s,
        None => return,
    };

    let signed_meta = match meta_reply.smeta {
        Some(sm) => sm,
        None => {
            warn!("MetaReply from {peer} contained no SignedMeta");
            return;
        }
    };

    // Rule 3: verify Ed25519 signature before storing.
    match folder.secret.verify(&signed_meta.meta, &signed_meta.signature) {
        Ok(true) => {}
        Ok(false) => {
            warn!("MetaReply from {peer}: signature invalid — dropping");
            return;
        }
        Err(e) => {
            warn!("MetaReply from {peer}: signature format error: {e:?} — dropping");
            return;
        }
    }

    let object_meta = match ObjectMetadata::decode(signed_meta.meta.as_slice()) {
        Ok(m) => m,
        Err(e) => {
            warn!("MetaReply from {peer}: failed to decode ObjectMetadata: {e}");
            return;
        }
    };

    let path_id = path_id_of(&object_meta);
    let revision = revision_of(&object_meta);

    meta_store.put(&path_id, revision, &signed_meta);
    info!(
        "Stored SignedMeta from {peer} for folder {} path_id={} revision={revision}",
        hex::encode(folder_id),
        hex::encode(&path_id),
    );

    // Store DataStream + ChunkMDs in our local DSS so the bucket can schedule downloads.
    if let Some(dss) = &folder.dss {
        if let Some(ds) = &meta_reply.datastream {
            dss.put_datastream(ds);
        }
        for cm in &meta_reply.chunk_mds {
            dss.put_chunk_md(cm);
        }
    }

    // Notify the downloader that the sender has these chunks (from the DataStream).
    if let Some(downloader_tx) = &folder.downloader_tx {
        if let Some(ds) = &meta_reply.datastream {
            for chunk_refh in &ds.chunk_md {
                // Resolve ct_hash from the DSS (just stored above).
                let ct_hash = if let Some(dss) = &folder.dss {
                    dss.get_chunk_md(chunk_refh)
                        .and_then(|cm| cm.chunk)
                        .map(|c| c.multihash)
                } else {
                    None
                };
                if let Some(ct) = ct_hash {
                    let _ = downloader_tx.try_send(DownloaderCmd::PeerHasChunk {
                        folder_id: folder_id.to_vec(),
                        peer_id: peer,
                        ct_hash: ct,
                    });
                }
            }
        }
    }

    // Forward the decoded ObjectMetadata to the bucket for conflict detection + assembly.
    if let Some(bucket_tx) = &folder.bucket_cmd_tx {
        info!(
            "on_meta_reply: forwarding ApplyRemoteMeta to bucket for path={} mtime={}",
            hex::encode(&object_meta.path),
            object_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
        );
        let _ = bucket_tx.try_send(BucketCmd::ApplyRemoteMeta {
            meta: object_meta,
            all_peers_lwt_capable: folder.all_peers_lwt_capable(),
            remote_device_name: peer.to_string(),
            remote_short_peer_id: hex::encode(&peer.to_bytes()[..4]),
        });
    }
}

// ── PEX event handler (§3.8a) ────────────────────────────────────────────────

fn handle_pex_event(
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
