//! Folder auth handshake codec and helpers for libp2p `request_response`.
//!
//! The handshake runs immediately after the Noise XX transport handshake:
//!
//! 1. Initiator sends `FolderHandshake { folder_id, auth_token, capabilities }`.
//! 2. Responder verifies `auth_token`, replies with its own `FolderHandshake`.
//! 3. Both sides admit the peer into the folder peer-set after mutual success.
//!
//! Token formula: `HMAC-SHA3-256(symmetric_key, sender_peer_id || receiver_peer_id)`

use std::io;

use async_trait::async_trait;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use librevault_core::proto::FolderHandshake;
use librevault_core::secret::Secret;

const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

pub const HANDSHAKE_PROTOCOL: &str = "/librevault/handshake/1.0.0";

pub const CAP_CAN_SIGN: u32 = 0x01;
pub const CAP_CAN_DECRYPT: u32 = 0x02;
pub const CAP_CAN_STORE: u32 = 0x04;

/// Return the capability bitfield for the given secret tier.
pub fn capabilities_for(secret: &Secret) -> u32 {
    match secret {
        Secret::Signer { .. } => CAP_CAN_SIGN | CAP_CAN_DECRYPT | CAP_CAN_STORE,
        Secret::Decrypter { .. } => CAP_CAN_DECRYPT | CAP_CAN_STORE,
        Secret::Verifier { .. } => 0,
    }
}

/// Length-prefixed protobuf codec for `FolderHandshake`.
#[derive(Clone, Default)]
pub struct HandshakeCodec;

#[async_trait]
impl request_response::Codec for HandshakeCodec {
    type Protocol = String;
    type Request = FolderHandshake;
    type Response = FolderHandshake;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_proto(io).await
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_proto(io).await
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_proto(io, req).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_proto(io, resp).await
    }
}

async fn read_proto<T, M>(io: &mut T) -> io::Result<M>
where
    T: AsyncRead + Unpin + Send,
    M: prost::Message + Default,
{
    let mut len_bytes = [0u8; 4];
    io.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "handshake message too large"));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    M::decode(&buf[..]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

async fn write_proto<T, M>(io: &mut T, msg: M) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
    M: prost::Message,
{
    let bytes = msg.encode_to_vec();
    let len_bytes = (bytes.len() as u32).to_be_bytes();
    io.write_all(&len_bytes).await?;
    io.write_all(&bytes).await?;
    io.flush().await?;
    Ok(())
}
