use std::path::PathBuf;
use std::sync::Arc;

use librevault_core::proto::{ChunkMetadata, DataStream, ObjectMetadata, ReferenceHash, Snapshot};
use tokio::sync::mpsc;

use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;

pub mod bucket;
pub mod pool;
pub mod worker;

#[derive(Clone)]
pub enum Policy {
    Orphan,
    SnapshotParent(ReferenceHash),
}

#[derive(Clone)]
pub struct IndexingTask {
    pub policy: Policy,
    pub path: PathBuf,
    pub root: PathBuf,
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
}

#[derive(Debug)]
pub(crate) struct IndexingTaskResult {
    pub(crate) routing_info: IndexingTaskRoutingInfo,
    pub(crate) object: ObjectMetadata,
    pub(crate) chunks: Vec<ChunkMetadata>,
    pub(crate) datastreams: Vec<DataStream>,
}

#[derive(Debug)]
pub enum IndexingEvent {
    SnapshotCreated {
        snapshot: Snapshot,
        objects: Vec<ObjectMetadata>,
        datastreams: Vec<DataStream>,
        chunks: Vec<ChunkMetadata>,
    },
}
