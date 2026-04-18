//! Sync protocol codec for libp2p `request_response`.
//!
//! Carries `SyncRequest` / `SyncResponse` over the `/librevault/sync/1.0.0`
//! substream. Framing is identical to the handshake codec: 4-byte big-endian
//! length prefix followed by the protobuf payload.
//!
//! MAX_MESSAGE_BYTES is set to 32 MiB to accommodate the largest expected
//! `BlockReply` (one encrypted chunk + overhead). Requests are always small.

use std::io;

use async_trait::async_trait;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use librevault_core::proto::{SyncRequest, SyncResponse};

pub const SYNC_PROTOCOL: &str = "/librevault/sync/1.0.0";

const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Default)]
pub struct SyncCodec;

#[async_trait]
impl request_response::Codec for SyncCodec {
    type Protocol = String;
    type Request = SyncRequest;
    type Response = SyncResponse;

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
        return Err(io::Error::new(io::ErrorKind::InvalidData, "sync message too large"));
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
