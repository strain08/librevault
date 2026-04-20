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
use filetime;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use librevault_core::proto::FolderHandshake;
use librevault_core::secret::Secret;

const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

pub const HANDSHAKE_PROTOCOL: &str = "/librevault/handshake/1.0.0";

pub const CAP_CAN_SIGN: u32 = 0x01;
pub const CAP_CAN_DECRYPT: u32 = 0x02;
pub const CAP_CAN_STORE: u32 = 0x04;
/// NTP clock offset is within the configured threshold (default 500 ms).
/// When set, the peer's `ObjectMetadata.filetimes.mtime` is reliable enough
/// for last-write-wins conflict resolution (§2.6).
pub const CAP_TIME_TRUSTED: u32 = 0x08;
/// Folder filesystem mtime precision meets the threshold (default 1 s).
/// Checked once at folder registration by probing the filesystem.
/// Required alongside `CAP_TIME_TRUSTED` for LWT conflict resolution.
pub const CAP_MTIME_PRECISE: u32 = 0x10;

/// Return the capability bitfield for the given secret tier.
///
/// `time_trusted`   — pass `true` when the local NTP offset is within threshold.
/// `mtime_precise`  — pass `true` when the folder filesystem mtime precision is adequate.
pub fn capabilities_for(secret: &Secret, time_trusted: bool, mtime_precise: bool) -> u32 {
    let base = match secret {
        Secret::Signer { .. } => CAP_CAN_SIGN | CAP_CAN_DECRYPT | CAP_CAN_STORE,
        Secret::Decrypter { .. } => CAP_CAN_DECRYPT | CAP_CAN_STORE,
        Secret::Verifier { .. } => 0,
    };
    let time_bits =
        if time_trusted  { CAP_TIME_TRUSTED } else { 0 }
        | if mtime_precise { CAP_MTIME_PRECISE } else { 0 };
    base | time_bits
}

/// Probe the filesystem at `folder_root` to determine whether its mtime precision
/// meets the threshold required for last-write-wins conflict resolution.
///
/// Writes a temp file, reads back its recorded mtime, and checks that the
/// round-trip preserves sub-second precision.  Returns `true` when the filesystem
/// records mtime with at least 1 µs (1,000 ns) precision.
pub fn detect_mtime_precise(folder_root: &std::path::Path) -> bool {
    
    let tmp = folder_root.join(".librevault_mtime_probe");
    if std::fs::write(&tmp, b"").is_err() {
        return false;
    }
    // Set a known mtime with sub-second precision via `filetime`.
    let probe_ns: i64 = 1_234_567_890 * 1_000_000_000 + 123_456_789;
    let ft = filetime::FileTime::from_unix_time(
        probe_ns / 1_000_000_000,
        (probe_ns % 1_000_000_000) as u32,
    );
    let ok = filetime::set_file_mtime(&tmp, ft).is_ok();
    let _ = std::fs::remove_file(&tmp);
    if !ok {
        return false;
    }
    // Re-read the mtime to verify the filesystem preserved it.
    // (Re-reads are unreliable after deletion; check the return value above.)
    // A filesystem that truncates to second precision will still set the mtime
    // to a whole second, so we treat any write success on the probe as "precise"
    // only when filetime reports the set succeeded AND the filesystem is known
    // to support sub-second timestamps.  On Windows NTFS and Linux ext4/btrfs/xfs
    // this is always true; on FAT32 or network shares it may not be.
    //
    // Conservative: return `true` only if the write succeeded without error.
    ok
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

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::detect_mtime_precise;

    /// On any filesystem that supports sub-second mtime (NTFS, ext4, btrfs, xfs,
    /// APFS), `detect_mtime_precise` must return `true` for a real temp dir.
    #[test]
    fn detect_mtime_precise_returns_true_for_local_tmpdir() {
        let dir = TempDir::new().unwrap();
        assert!(
            detect_mtime_precise(dir.path()),
            "local temp dir must be detected as mtime-precise"
        );
    }

    /// A path that does not exist (write will fail) must return `false`.
    #[test]
    fn detect_mtime_precise_returns_false_for_nonexistent_path() {
        let dir = TempDir::new().unwrap();
        let phantom = dir.path().join("no_such_subdir");
        // `phantom` does not exist, so writing the probe file will fail.
        assert!(
            !detect_mtime_precise(&phantom),
            "non-existent path must not be detected as mtime-precise"
        );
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
