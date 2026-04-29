use std::sync::Arc;
use futures::{StreamExt, stream};
use tokio::sync::mpsc;
use libp2p::{PeerId, request_response};
use prost::Message;
use tracing::{debug, warn};
use hex;

use crate::rdb::RocksDBObjectCRUD;

use librevault_core::proto::{
    SyncRequest, SyncResponse, sync_request, sync_response, MetaRequest, MetaReply,
    BlockRequest, BlockReply, BlockReplyItem, ReferenceHash, EncryptedData, ObjectMetadata,
    DataStream, ChunkMetadata,
};
use super::gossip;
use librevault_core::encryption::EncryptedDataExt;
use librevault_core::indexer::reference::ReferenceExt;
use librevault_core::chunk::ChunkSink;

use crate::p2p::behaviour::NodeBehaviour;
use crate::p2p::SwarmState;
use crate::p2p::P2PCmd;
use crate::downloader::DownloaderCmd;
use crate::bucket::BucketCmd;
use crate::signed_meta_storage::{path_id_of, revision_of};

// ── Handlers ──────────────────────────────────────────────────────────────────

pub(crate) fn handle_event(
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
                Some(sync_request::Request::HaveMeta(have_meta)) => {
                    let ack = SyncResponse { folder_id: folder_id.clone(), response: None };
                    let _ = swarm.behaviour_mut().sync.send_response(channel, ack);
                    gossip::on_have_meta(swarm, state, &folder_id, peer, peer, have_meta);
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

pub(crate) async fn on_block_request(
    state: Arc<tokio::sync::Mutex<SwarmState>>,
    peer: PeerId,
    folder_id: Vec<u8>,
    block_req: BlockRequest,
    channel: request_response::ResponseChannel<SyncResponse>,
    cmd_tx: mpsc::Sender<P2PCmd>,
) {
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

    const SUB_BATCH: usize = 16;

    stream::iter(block_req.chunks)
        .map(|item| {
            let state = state.clone();
            let folder_id = folder_id.clone();
            async move {
                build_block_reply(&state, &peer, &folder_id, &item.ct_hash, item.offset, item.size).await
            }
        })
        .buffer_unordered(SUB_BATCH)
        .filter_map(|x| async move { x })
        .chunks(SUB_BATCH)
        .for_each(|batch| {
            let cmd_tx = cmd_tx.clone();
            let folder_id = folder_id.clone();
            async move {
                let _ = cmd_tx.send(P2PCmd::SendPushBlockReply {
                    peer_id: peer,
                    folder_id,
                    reply: BlockReply { chunks: batch },
                }).await;
            }
        })
        .await;
}

async fn build_block_reply(
    state: &Arc<tokio::sync::Mutex<SwarmState>>,
    peer: &PeerId,
    folder_id: &[u8],
    ct_hash_bytes: &[u8],
    offset: u32,
    _size: u32,
) -> Option<BlockReplyItem> {
    let ct_hash = ReferenceHash { multihash: ct_hash_bytes.to_vec() };

    let (chunk_md_refh, chunk_md, chunk_store, enc_storage, enc_key) = {
        let state_guard = state.lock().await;
        let folder = state_guard.folders.get(folder_id)?;

        if !folder.authenticated_peers.contains(peer) {
            return None;
        }

        if folder.peer_choke.get(peer).map(|s| s.am_choking).unwrap_or(false) {
            return None;
        }

        let dss = folder.dss.as_ref()?;
        let chunk_store = folder.chunk_store.as_ref()?.clone();
        let enc_storage = folder.enc_storage.clone();

        let chunk_md_refh = dss.resolve_chunk_md_by_ct_hash(&ct_hash)?;
        let chunk_md = dss.get_chunk_md(&chunk_md_refh)?;

        let enc_key = match folder.secret.get_symmetric_key() {
            Ok(k) => k.to_vec(),
            Err(_) => return None,
        };

        (chunk_md_refh, chunk_md, chunk_store, enc_storage, enc_key)
    };

    if let Ok(Some(ciphertext)) = chunk_store.get_ciphertext(&chunk_md_refh).await {
        return Some(BlockReplyItem {
            ct_hash: ct_hash_bytes.to_vec(),
            offset,
            data: ciphertext,
        });
    }

    let enc_meta = chunk_md.encryption_metadata?;

    let result = match chunk_store.get(&chunk_md_refh, None).await {
        Ok(r) => r,
        Err(_) => return None,
    };

    let enc_data = EncryptedData::encrypt(&result.chunk, &enc_key, enc_meta);

    let actual_ct_hash = ReferenceHash::from_serialized(&enc_data.ciphertext);
    if actual_ct_hash != ct_hash {
        return None;
    }

    if let Some(enc) = enc_storage {
        let _ = enc.put_raw(&chunk_md_refh, enc_data.clone()).await;
    }

    Some(BlockReplyItem {
        ct_hash: ct_hash_bytes.to_vec(),
        offset,
        data: enc_data.ciphertext,
    })
}

pub(crate) fn on_meta_request(
    swarm: &mut libp2p::Swarm<NodeBehaviour>,
    state: &SwarmState,
    _peer: PeerId,
    folder_id: &[u8],
    meta_req: MetaRequest,
    channel: request_response::ResponseChannel<SyncResponse>,
) {
    let folder = match state.folders.get(folder_id) {
        Some(f) => f,
        None => return,
    };

    let meta_store = match &folder.meta_store {
        Some(s) => s,
        None => return,
    };

    let rev = match meta_req.revision {
        Some(r) => r,
        None => return,
    };

    let signed_meta = match meta_store.get(&rev.path_id, rev.revision) {
        Some(sm) => sm,
        None => {
            let reply = SyncResponse { folder_id: folder_id.to_vec(), response: None };
            let _ = swarm.behaviour_mut().sync.send_response(channel, reply);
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

    let _ = swarm.behaviour_mut().sync.send_response(channel, response);
}

pub(crate) fn on_meta_reply(
    state: &SwarmState,
    peer: PeerId,
    folder_id: &[u8],
    meta_reply: MetaReply,
) {
    let folder = match state.folders.get(folder_id) {
        Some(f) => f,
        None => return,
    };

    let signed = match meta_reply.smeta {
        Some(s) => s,
        None => return,
    };

    let secret = &folder.secret;
    if let Err(e) = secret.verify(&signed.meta, &signed.signature) {
        warn!("[p2p] MetaReply signature verification failed from {peer}: {e:?}");
        return;
    }

    let meta = match ObjectMetadata::decode(signed.meta.as_ref()) {
        Ok(m) => m,
        Err(e) => {
            warn!("[p2p] Failed to decode ObjectMetadata in MetaReply from {peer}: {e}");
            return;
        }
    };

    let path_id = path_id_of(&meta);
    let revision = revision_of(&meta);

    if let Some(ms) = &folder.meta_store {
        ms.put(&path_id, revision, &signed);
    }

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

    if let Some(tx) = &folder.bucket_cmd_tx {
        let _ = tx.try_send(BucketCmd::ApplyRemoteMeta {
            meta,
            all_peers_lwt_capable: folder.all_peers_lwt_capable(),
            remote_device_name: "TODO".to_string(),
            remote_short_peer_id: peer.to_string()[..7].to_string(),
        });
    }
}

pub(crate) fn on_choke_signal(state: &mut SwarmState, peer: PeerId, folder_id: &[u8], choked: bool) {
    if let Some(folder) = state.folders.get_mut(folder_id) {
        if let Some(cs) = folder.peer_choke.get_mut(&peer) {
            cs.peer_choking = choked;
            if let Some(tx) = &folder.downloader_tx {
                let _ = if choked {
                    tx.try_send(DownloaderCmd::PeerChoked { peer_id: peer })
                } else {
                    tx.try_send(DownloaderCmd::PeerUnchoked { peer_id: peer })
                };
            }
        }
    }
}

pub(crate) fn on_interest_signal(state: &mut SwarmState, peer: PeerId, folder_id: &[u8], interested: bool) {
    if let Some(folder) = state.folders.get_mut(folder_id) {
        if let Some(cs) = folder.peer_choke.get_mut(&peer) {
            cs.peer_interested = interested;
        }
    }
}

pub(crate) fn on_choke_cmd(swarm: &mut libp2p::Swarm<NodeBehaviour>, state: &mut SwarmState, folder_id: &[u8], peer_id: &PeerId, choked: bool) {
    if let Some(folder) = state.folders.get_mut(folder_id) {
        if let Some(cs) = folder.peer_choke.get_mut(peer_id) {
            cs.am_choking = choked;
            let req = SyncRequest {
                folder_id: folder_id.to_vec(),
                request: Some(if choked {
                    sync_request::Request::Choke(librevault_core::proto::ChokeSignal {})
                } else {
                    sync_request::Request::Unchoke(librevault_core::proto::UnchokeSignal {})
                }),
            };
            swarm.behaviour_mut().sync.send_request(peer_id, req);
        }
    }
}

pub(crate) fn on_interest_cmd(swarm: &mut libp2p::Swarm<NodeBehaviour>, state: &mut SwarmState, folder_id: &[u8], peer_id: &PeerId, interested: bool) {
    if let Some(folder) = state.folders.get_mut(folder_id) {
        if let Some(cs) = folder.peer_choke.get_mut(peer_id) {
            cs.am_interested = interested;
            let req = SyncRequest {
                folder_id: folder_id.to_vec(),
                request: Some(if interested {
                    sync_request::Request::Interested(librevault_core::proto::InterestedSignal {})
                } else {
                    sync_request::Request::NotInterested(librevault_core::proto::NotInterestedSignal {})
                }),
            };
            swarm.behaviour_mut().sync.send_request(peer_id, req);
        }
    }
}
