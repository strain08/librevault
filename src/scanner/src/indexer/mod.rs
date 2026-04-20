//! Indexing pipeline types: tasks, policies, and the event emitted when a
//! snapshot is assembled.
//!
//! # Flow
//!
//! 1. Caller submits [`IndexingTask`]s to [`BucketIndexerHandle`](bucket::BucketIndexerHandle).
//! 2. Each task is executed by an [`IndexerPool`](pool::IndexerPool) worker
//!    ([`worker::run_indexer_task`]).
//! 3. Completed [`IndexingTaskResult`]s are gathered into a
//!    [`SnapshotTaskGroup`](bucket); once the group is finalized a
//!    [`Snapshot`] is built and emitted as
//!    [`IndexingEvent::SnapshotCreated`].

use std::path::PathBuf;
use std::sync::Arc;

use librevault_core::proto::{ChunkMetadata, DataStream, ObjectMetadata, ReferenceHash, Snapshot};
use tokio::sync::mpsc;

use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;

pub mod bucket;
pub mod pool;
pub mod preset;
pub mod worker;

/// How an [`IndexingTask`] relates to previous snapshots.
#[derive(Clone)]
pub enum Policy {
    /// No parent snapshot — produce a standalone (full) snapshot.
    Orphan,
    /// Incremental snapshot whose parent is the given reference hash.
    SnapshotParent(ReferenceHash),
}

/// What the worker should do with the path.
#[derive(Clone, PartialEq, Eq)]
pub enum IndexingTaskKind {
    /// Read and chunk the file, producing a normal [`ObjectMetadata`].
    Index,
    /// The file has been deleted — produce a deletion [`ObjectMetadata`] record
    /// without touching the filesystem.
    Delete,
}

/// A request to index (or record the deletion of) one filesystem entry.
#[derive(Clone)]
pub struct IndexingTask {
    /// Whether to index content or record a deletion.
    pub kind: IndexingTaskKind,
    /// Relationship to existing snapshots.
    pub policy: Policy,
    /// Absolute path to the file or directory to index.
    pub path: PathBuf,
    /// Bucket root; used to compute the relative [`PointerPath`](librevault_core::path::PointerPath).
    pub root: PathBuf,
    /// Ensure the produced [`ObjectMetadata`] has revision >= this value (P4).
    pub min_revision: i64,
}

pub(crate) struct IndexingTaskRoutingInfo {
    pub(crate) group: usize,
    pub(crate) id: usize,
    pub(crate) result_tx: mpsc::Sender<IndexingTaskResult>,
}

impl std::fmt::Debug for IndexingTaskRoutingInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexingTaskRoutingInfo")
            .field("group", &self.group)
            .field("id", &self.id)
            .finish()
    }
}

pub(crate) struct WrappedIndexingTask {
    pub(crate) routing_info: IndexingTaskRoutingInfo,
    pub(crate) task: IndexingTask,
    pub(crate) ms: Arc<MaterializedFolder>,
    pub(crate) dss: Arc<DataStreamStorage>,
    /// `BufReader` capacity for the blocking file-read pass (P9).
    /// Sourced from `IndexerPool::read_buffer_bytes()`.
    pub(crate) read_buffer_bytes: usize,
    /// AES-256-GCM-SIV symmetric key for chunk encryption.
    /// Derived from the folder secret; zero-filled when no secret is configured.
    pub(crate) enc_key: [u8; 32],
}

#[derive(Debug)]
pub(crate) struct IndexingTaskResult {
    pub(crate) routing_info: IndexingTaskRoutingInfo,
    pub(crate) object: ObjectMetadata,
    pub(crate) chunks: Vec<ChunkMetadata>,
    pub(crate) datastreams: Vec<DataStream>,
}

/// Events emitted by the bucket indexer once a group of tasks is complete.
#[derive(Debug)]
pub enum IndexingEvent {
    /// A full snapshot was assembled from one or more completed indexing tasks.
    SnapshotCreated {
        snapshot: Snapshot,
        objects: Vec<ObjectMetadata>,
        datastreams: Vec<DataStream>,
        chunks: Vec<ChunkMetadata>,
    },
}
