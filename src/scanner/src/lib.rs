//! `scanner` — core sync library.
//!
//! All daemon logic lives here.  The `daemon-rs` binary is the production
//! entry point; `scanner/tests/` uses this crate directly for integration tests.

pub mod archive;
pub mod bucket_state_store;
pub mod assembler;
pub mod bucket;
pub mod folder_engine;
pub mod chunk_batch_flusher;
pub mod downloader;
pub mod conflict;
pub mod gc;
pub mod chunkstorage;
pub mod path_index;
pub mod datastream_storage;
pub mod directory_watcher;
pub mod identity;
pub mod indexer;
pub mod object_storage;
pub mod p2p;
pub mod rdb;
pub mod signed_meta_storage;
pub mod snapshot_storage;
pub mod sqlentity;
