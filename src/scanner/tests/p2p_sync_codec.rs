//! Encode/decode roundtrip tests for `SyncRequest` and `SyncResponse` (§2.3).
//!
//! These are unit-style tests: they exercise the protobuf serialisation
//! directly without spinning up a swarm.

use librevault_core::proto::{
    BlockReply, BlockReplyItem, BlockRequest, MetaReply, MetaRequest, PathRevision, SignedMeta,
    SyncRequest, SyncResponse, sync_request, sync_response,
};
use prost::Message;

fn roundtrip_request(req: SyncRequest) -> SyncRequest {
    let bytes = req.encode_to_vec();
    SyncRequest::decode(bytes.as_slice()).expect("decode SyncRequest")
}

fn roundtrip_response(resp: SyncResponse) -> SyncResponse {
    let bytes = resp.encode_to_vec();
    SyncResponse::decode(bytes.as_slice()).expect("decode SyncResponse")
}

#[test]
fn meta_request_roundtrip() {
    let folder_id = vec![0xABu8; 32];
    let path_id = vec![0x01u8; 32];
    let revision = 1_700_000_000i64;

    let req = SyncRequest {
        folder_id: folder_id.clone(),
        request: Some(sync_request::Request::MetaRequest(MetaRequest {
            revision: Some(PathRevision { path_id: path_id.clone(), revision }),
        })),
    };

    let decoded = roundtrip_request(req);

    assert_eq!(decoded.folder_id, folder_id);
    match decoded.request.expect("request oneof") {
        sync_request::Request::MetaRequest(mr) => {
            let rev = mr.revision.expect("PathRevision");
            assert_eq!(rev.path_id, path_id);
            assert_eq!(rev.revision, revision);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn block_request_roundtrip() {
    let folder_id = vec![0xCDu8; 32];
    let ct_hash = vec![0xFFu8; 32];

    let req = SyncRequest {
        folder_id: folder_id.clone(),
        request: Some(sync_request::Request::BlockRequest(BlockRequest {
            chunks: vec![librevault_core::proto::BlockRequestItem {
                ct_hash: ct_hash.clone(),
                offset: 65536,
                size: 131072,
            }],
        })),
    };

    let decoded = roundtrip_request(req);

    assert_eq!(decoded.folder_id, folder_id);
    match decoded.request.expect("request oneof") {
        sync_request::Request::BlockRequest(br) => {
            assert_eq!(br.chunks.len(), 1);
            assert_eq!(br.chunks[0].ct_hash, ct_hash);
            assert_eq!(br.chunks[0].offset, 65536);
            assert_eq!(br.chunks[0].size, 131072);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn meta_reply_roundtrip() {
    let folder_id = vec![0x11u8; 32];
    let meta_bytes = b"serialized-object-metadata".to_vec();
    let sig_bytes = vec![0x42u8; 64];
    let bitfield = vec![0b1010_1010u8, 0b1111_0000u8];

    let resp = SyncResponse {
        folder_id: folder_id.clone(),
        response: Some(sync_response::Response::MetaReply(MetaReply {
            smeta: Some(SignedMeta { meta: meta_bytes.clone(), signature: sig_bytes.clone() }),
            bitfield: bitfield.clone(),
            datastream: None,
            chunk_mds: vec![],
        })),
    };

    let decoded = roundtrip_response(resp);

    assert_eq!(decoded.folder_id, folder_id);
    match decoded.response.expect("response oneof") {
        sync_response::Response::MetaReply(mr) => {
            let smeta = mr.smeta.expect("SignedMeta");
            assert_eq!(smeta.meta, meta_bytes);
            assert_eq!(smeta.signature, sig_bytes);
            assert_eq!(mr.bitfield, bitfield);
        }
    }
}

#[test]
fn block_reply_push_roundtrip() {
    // §3.8c: BlockReply travels as a SyncRequest push, not a SyncResponse.
    let folder_id = vec![0x22u8; 32];
    let ct_hash = vec![0xDEu8; 32];
    let data = vec![0x55u8; 4096];

    let req = SyncRequest {
        folder_id: folder_id.clone(),
        request: Some(sync_request::Request::BlockReply(BlockReply {
            chunks: vec![BlockReplyItem { ct_hash: ct_hash.clone(), offset: 0, data: data.clone() }],
        })),
    };

    let decoded = roundtrip_request(req);

    assert_eq!(decoded.folder_id, folder_id);
    match decoded.request.expect("request oneof") {
        sync_request::Request::BlockReply(br) => {
            assert_eq!(br.chunks.len(), 1);
            let item = &br.chunks[0];
            assert_eq!(item.ct_hash, ct_hash);
            assert_eq!(item.offset, 0);
            assert_eq!(item.data, data);
        }
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn empty_sync_request_has_no_inner_oneof() {
    // An envelope with folder_id but no inner request is valid protobuf.
    let req = SyncRequest { folder_id: vec![0u8; 32], request: None };
    let decoded = roundtrip_request(req);
    assert!(decoded.request.is_none());
}
