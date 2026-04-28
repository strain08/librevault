use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use super::DeferredMeta;
use crate::directory_watcher::WatcherChangeKind;
use librevault_core::proto::ReferenceHash;

/// Volatile process state for the bucket actor.
pub(crate) struct BucketState {
    pub ignorer: super::ignore::Ignorer,
    /// Reference hash of the most recently produced snapshot.
    pub last_snapshot_ref: Option<ReferenceHash>,
    /// Remote metas deferred because a local edit was in-flight at detection time.
    pub(super) deferred_remote_metas: Vec<DeferredMeta>,
    /// PointerPath bytes of paths whose next watcher `Deleted` event should be
    /// suppressed because the deletion was performed by remote assembly.
    pub suppressed_deletions: HashSet<Vec<u8>>,
    /// Debounce map: path → (time of last watcher event, what happened, is_dir).
    pub pending: HashMap<PathBuf, (Instant, WatcherChangeKind, bool)>,
}

impl BucketState {
    pub fn new(ignorer: super::ignore::Ignorer, last_snapshot_ref: Option<ReferenceHash>) -> Self {
        Self {
            ignorer,
            last_snapshot_ref,
            deferred_remote_metas: Vec::new(),
            suppressed_deletions: HashSet::new(),
            pending: HashMap::new(),
        }
    }

    /// Drain all deferred metas whose path appears in `indexed_paths`, returning
    /// them for re-queuing.  The remainder stays in `deferred_remote_metas`.
    pub(super) fn take_deferred_for(
        &mut self,
        indexed_paths: &HashSet<Vec<u8>>,
    ) -> Vec<DeferredMeta> {
        let all: Vec<DeferredMeta> = self.deferred_remote_metas.drain(..).collect();
        let (to_requeue, to_keep): (Vec<DeferredMeta>, Vec<DeferredMeta>) = all
            .into_iter()
            .partition(|d| indexed_paths.contains(&d.meta.path));
        self.deferred_remote_metas = to_keep;
        to_requeue
    }
}
