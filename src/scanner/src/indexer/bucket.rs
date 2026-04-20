//! Bucket-level indexer: collects per-file tasks into snapshot groups.
//!
//! [`spawn_bucket_indexer`] starts a Tokio task that:
//! 1. Receives [`IndexingTask`]s via a channel.
//! 2. Assigns each task to the current open [`SnapshotTaskGroup`].
//! 3. Dispatches tasks to the [`IndexerPool`] for parallel execution.
//! 4. When all tasks in a group are complete, builds a [`Snapshot`] and emits
//!    an [`IndexingEvent::SnapshotCreated`].
//!
//! Tasks submitted between two `SnapshotCreated` emissions are batched into
//! the same group so that a single `reindex_all` produces exactly one snapshot.

use std::collections::VecDeque;
use std::sync::Arc;

use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::proto::{snapshot, ReferenceHash, Snapshot};
use slab::Slab;
use tokio::sync::mpsc;
use tracing::debug;

use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;
use crate::indexer::pool::IndexerPool;
use crate::indexer::{
    IndexingEvent, IndexingTask, IndexingTaskResult, IndexingTaskRoutingInfo, Policy,
    WrappedIndexingTask,
};

struct SnapshotTaskGroup {
    parent: Option<ReferenceHash>,
    tasks: Vec<(IndexingTask, Option<IndexingTaskResult>)>,
    total_objects: usize,
    total_chunks: usize,
    total_datastreams: usize,
}

impl SnapshotTaskGroup {
    fn new(parent: Option<ReferenceHash>) -> Self {
        Self { parent, tasks: vec![], total_objects: 0, total_chunks: 0, total_datastreams: 0 }
    }

    fn is_finalized(&self) -> bool {
        self.tasks.len() == self.total_objects
    }

    fn register_task(&mut self, task: &IndexingTask) -> usize {
        self.tasks.push((task.clone(), None));
        self.tasks.len() - 1
    }

    fn set_result(&mut self, result: IndexingTaskResult) {
        self.total_objects += 1;
        self.total_chunks += result.chunks.len();
        self.total_datastreams += result.datastreams.len();
        let task_id = result.routing_info.id;
        debug_assert!(self.tasks[task_id].1.is_none(), "Indexing result is repeated!");
        self.tasks[task_id].1 = Some(result);
    }
}

/// Handle to the bucket indexer task.  Send [`IndexingTask`]s via `cmd_tx`.
pub struct BucketIndexerHandle {
    pub cmd_tx: mpsc::Sender<IndexingTask>,
}

/// Spawn the bucket indexer task and return its handle.
///
/// - `pool` — shared worker pool that limits indexing concurrency.
/// - `ms` — materialized folder for plaintext-hash deduplication lookups.
/// - `dss` — datastream/chunk RocksDB store.
/// - `event_tx` — channel on which [`IndexingEvent`]s are sent.
pub fn spawn_bucket_indexer(
    pool: Arc<IndexerPool>,
    ms: Arc<MaterializedFolder>,
    dss: Arc<DataStreamStorage>,
    event_tx: mpsc::Sender<IndexingEvent>,
    enc_key: [u8; 32],
) -> BucketIndexerHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    tokio::spawn(run_bucket_indexer(cmd_rx, pool, ms, dss, event_tx, enc_key));
    BucketIndexerHandle { cmd_tx }
}

async fn run_bucket_indexer(
    mut cmd_rx: mpsc::Receiver<IndexingTask>,
    pool: Arc<IndexerPool>,
    ms: Arc<MaterializedFolder>,
    dss: Arc<DataStreamStorage>,
    event_tx: mpsc::Sender<IndexingEvent>,
    enc_key: [u8; 32],
) {
    let mut groups: Slab<SnapshotTaskGroup> = Default::default();
    let mut groups_a: VecDeque<usize> = Default::default();
    let (result_tx, mut result_rx) = mpsc::channel::<IndexingTaskResult>(256);

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(task) = cmd else { break };

                let group_id = if !groups_a.is_empty() {
                    *groups_a.front().unwrap()
                } else {
                    let parent = match &task.policy {
                        Policy::Orphan => None,
                        Policy::SnapshotParent(h) => Some(h.clone()),
                    };
                    let group_id = groups.insert(SnapshotTaskGroup::new(parent));
                    groups_a.push_back(group_id);
                    group_id
                };
                debug!("Group ID: {group_id}");

                let id = groups[group_id].register_task(&task);

                let wrapped = WrappedIndexingTask {
                    routing_info: IndexingTaskRoutingInfo {
                        group: group_id,
                        id,
                        result_tx: result_tx.clone(),
                    },
                    task,
                    ms: ms.clone(),
                    dss: dss.clone(),
                    read_buffer_bytes: pool.read_buffer_bytes(),
                    enc_key,
                };

                let pool = pool.clone();
                tokio::spawn(async move { pool.run(wrapped).await });
            }

            result = result_rx.recv() => {
                let Some(result) = result else { break };
                let group_key = result.routing_info.group;
                groups[group_key].set_result(result);

                if groups[group_key].is_finalized() {
                    groups_a.pop_front();
                    let group = groups.remove(group_key);
                    let mut objects = Vec::with_capacity(group.total_objects);
                    let mut chunks = Vec::with_capacity(group.total_chunks);
                    let mut datastreams = Vec::with_capacity(group.total_datastreams);

                    for result in group.tasks.into_iter().map(|v| v.1.unwrap()) {
                        objects.push(result.object);
                        chunks.extend(result.chunks);
                        datastreams.extend(result.datastreams);
                    }

                    debug!(
                        "Building snapshot: objects={}, chunks={}, datastreams={}",
                        objects.len(), chunks.len(), datastreams.len()
                    );

                    let (parents, snapshot_type) = match group.parent {
                        None => (vec![], snapshot::Type::Full as i32),
                        Some(h) => (vec![h], snapshot::Type::Delta as i32),
                    };
                    let snapshot = Snapshot {
                        parents,
                        r#type: snapshot_type,
                        object_md: objects.iter().map(|o| o.reference().1).collect(),
                        datastream: datastreams.iter().map(|d| d.reference().1).collect(),
                    };

                    let _ = event_tx.send(IndexingEvent::SnapshotCreated {
                        snapshot,
                        objects,
                        datastreams,
                        chunks,
                    }).await;
                }
            }
        }
    }
}
