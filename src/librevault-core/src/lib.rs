//! Core types and primitives for Librevault.
//!
//! This crate provides everything shared between the daemon and external tools:
//!
//! - [`secret`] — folder [`Secret`](secret::Secret) with three privilege levels
//!   (sign / decrypt / verify) and Base58+Luhn serialization.
//! - [`encryption`] — AES-256-GCM-SIV chunk encryption backed by the proto
//!   [`EncryptedData`](proto::EncryptedData) message.
//! - [`path`] — cross-platform, unicode-normalized path representation
//!   ([`PointerPath`](path::PointerPath)).
//! - [`indexer`] — traits and helpers for building object metadata, chunk
//!   metadata, and content-addressable references from filesystem entries.
//! - [`proto`] — Prost-generated Protobuf types (meta v2, protocol v1,
//!   internal v2, controller v1).

pub mod chunk;
pub mod encryption;
pub mod indexer;
pub mod path;
pub mod secret;

pub mod proto {
    pub use self::meta::v2::*;
    pub mod meta {
        pub use self::v2::*;
        pub mod v2 {
            include!(concat!(env!("OUT_DIR"), "/librevault.meta.v2.rs"));
        }
    }

    pub use self::protocol::*;
    pub mod protocol {
        pub use self::v1::*;
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/librevault.protocol.v1.rs"));
        }
    }

    pub use self::internal::*;
    pub mod internal {
        pub use self::v2::*;
        pub mod v2 {
            include!(concat!(env!("OUT_DIR"), "/librevault.internal.v1.rs"));
        }
    }

    pub use self::controller::*;
    pub mod controller {
        pub const FILE_DESCRIPTOR_SET: &[u8] = include_bytes!(concat!(
            env!("OUT_DIR"),
            concat!("/librevault.controller.v1.bin")
        ));
        include!(concat!(env!("OUT_DIR"), "/librevault.controller.v1.rs"));
    }
}
