//! Semaphore-bounded worker pool for indexing tasks.

use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::indexer::preset::IndexerPreset;
use crate::indexer::worker::run_indexer_task;
use crate::indexer::WrappedIndexingTask;

/// A pool that limits concurrent indexing tasks according to the active
/// [`IndexerPreset`].
///
/// Each call to [`run`](Self::run) acquires one semaphore permit before
/// executing the task.
pub struct IndexerPool {
    semaphore: Arc<Semaphore>,
    preset: IndexerPreset,
}

impl IndexerPool {
    /// Create a new pool sized to [`IndexerPreset::thread_count`].
    pub fn new(preset: IndexerPreset) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(preset.thread_count())),
            preset,
        }
    }

    /// `BufReader` capacity the pool passes to each worker (P9).
    pub fn read_buffer_bytes(&self) -> usize {
        self.preset.read_buffer_bytes()
    }

    /// Acquire a concurrency slot and run the task. Intended to be called from
    /// inside a `tokio::spawn` so the caller is not blocked.
    pub(crate) async fn run(&self, task: WrappedIndexingTask) {
        let _permit = self.semaphore.acquire().await.unwrap();
        run_indexer_task(task, self.preset).await;
    }
}

impl Default for IndexerPool {
    fn default() -> Self {
        Self::new(IndexerPreset::default())
    }
}
