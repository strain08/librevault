//! Semaphore-bounded worker pool for indexing tasks.

use std::sync::Arc;

use tokio::sync::Semaphore;
use tracing::warn;

use crate::indexer::worker::run_indexer_task;
use crate::indexer::WrappedIndexingTask;

/// A pool that limits concurrent indexing tasks to the number of logical CPUs.
///
/// Each call to [`run`](Self::run) acquires one semaphore permit before
/// executing the task, so at most `available_parallelism` tasks run at once.
pub struct IndexerPool {
    semaphore: Arc<Semaphore>,
}

impl IndexerPool {
    /// Create a new pool sized to [`std::thread::available_parallelism`].
    pub fn new() -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            semaphore: Arc::new(Semaphore::new(threads)),
        }
    }

    /// Acquire a concurrency slot and run the task. Intended to be called from
    /// inside a `tokio::spawn` so the caller is not blocked.
    pub async fn run(&self, task: WrappedIndexingTask) {
        let _permit = self.semaphore.acquire().await.unwrap();
        run_indexer_task(task).await;
    }
}
