//! `scanner` library — exposes internals for integration tests.
//!
//! All modules are declared here so that `scanner/tests/` can reference them
//! as `scanner::module::Type`.  Production entry point lives in `main.rs`.

pub mod archive;
pub mod assembler;
pub mod bucket;
pub mod chunkstorage;
pub mod path_index;
pub mod datastream_storage;
pub mod directory_watcher;
pub mod identity;
pub mod indexer;
pub mod object_storage;
pub mod p2p;
pub mod rdb;
pub mod snapshot_storage;
pub mod sqlentity;
