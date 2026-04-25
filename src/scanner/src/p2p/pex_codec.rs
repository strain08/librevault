use async_trait::async_trait;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{request_response, Multiaddr, PeerId};
use std::io;

pub const PEX_PROTOCOL: &str = "/librevault/pex/1.0.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PexRequest;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PexReply {
    pub peers: Vec<(PeerId, Vec<Multiaddr>)>,
}

#[derive(Default, Clone)]
pub struct PexCodec;

#[async_trait]
impl request_response::Codec for PexCodec {
    type Protocol = String;
    type Request = PexRequest;
    type Response = PexReply;

    async fn read_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut len_bytes = [0u8; 4];
        io.read_exact(&mut len_bytes).await?;
        let len = u32::from_le_bytes(len_bytes);
        if len != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Expected 0-length PexRequest"));
        }
        Ok(PexRequest)
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut len_bytes = [0u8; 4];
        io.read_exact(&mut len_bytes).await?;
        let total_len = u32::from_le_bytes(len_bytes) as usize;
        if total_len > 1_000_000 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "PEX reply too large"));
        }

        let mut buf = vec![0u8; total_len];
        io.read_exact(&mut buf).await?;
        
        let mut cursor = io::Cursor::new(buf);
        let mut peers = Vec::new();
        
        while cursor.position() < total_len as u64 {
            // PeerId
            let mut pid_len_bytes = [0u8; 4];
            io::Read::read_exact(&mut cursor, &mut pid_len_bytes)?;
            let pid_len = u32::from_le_bytes(pid_len_bytes) as usize;
            let mut pid_bytes = vec![0u8; pid_len];
            io::Read::read_exact(&mut cursor, &mut pid_bytes)?;
            let peer_id = PeerId::from_bytes(&pid_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            
            // Multiaddrs
            let mut addrs_count_bytes = [0u8; 4];
            io::Read::read_exact(&mut cursor, &mut addrs_count_bytes)?;
            let addrs_count = u32::from_le_bytes(addrs_count_bytes) as usize;
            let mut addrs = Vec::with_capacity(addrs_count);
            for _ in 0..addrs_count {
                let mut addr_len_bytes = [0u8; 4];
                io::Read::read_exact(&mut cursor, &mut addr_len_bytes)?;
                let addr_len = u32::from_le_bytes(addr_len_bytes) as usize;
                let mut addr_bytes = vec![0u8; addr_len];
                io::Read::read_exact(&mut cursor, &mut addr_bytes)?;
                let addr = Multiaddr::try_from(addr_bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                addrs.push(addr);
            }
            
            peers.push((peer_id, addrs));
        }
        
        Ok(PexReply { peers })
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        _: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&0u32.to_le_bytes()).await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let mut buf = Vec::new();
        for (peer_id, addrs) in res.peers {
            let pid_bytes = peer_id.to_bytes();
            buf.extend_from_slice(&(pid_bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(&pid_bytes);
            
            buf.extend_from_slice(&(addrs.len() as u32).to_le_bytes());
            for addr in addrs {
                let addr_bytes = addr.to_vec();
                buf.extend_from_slice(&(addr_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(&addr_bytes);
            }
        }
        
        io.write_all(&(buf.len() as u32).to_le_bytes()).await?;
        io.write_all(&buf).await?;
        Ok(())
    }
}
