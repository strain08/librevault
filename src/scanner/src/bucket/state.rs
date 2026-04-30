use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use hex;

use super::DeferredMeta;
use crate::directory_watcher::WatcherChangeKind;
use librevault_core::proto::ReferenceHash;

/// Volatile process state for the bucket actor.
pub(crate) struct BucketState {
    pub(super) ignorer: super::ignore::Ignorer,
    /// Reference hash of the most recently produced snapshot.
    pub(super) last_snapshot_ref: Option<ReferenceHash>,
    /// Remote metas deferred because a local edit was in-flight at detection time.
    pub(super) deferred_remote_metas: Vec<DeferredMeta>,
    /// PointerPath bytes of paths whose next watcher `Deleted` event should be
    /// suppressed because the deletion was performed by remote assembly.
    pub(super) suppressed_deletions: HashSet<Vec<u8>>,
    /// Debounce map: path → (time of last watcher event, what happened, is_dir).
    pub(super) pending: HashMap<PathBuf, (Instant, WatcherChangeKind, bool)>,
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

    pub(super) fn snapshot_ref(&self) -> Option<&ReferenceHash> {
        self.last_snapshot_ref.as_ref()
    }

    /// Advance the snapshot pointer. Always paired with persisting to `bucket_state_store`.
    pub(super) fn set_snapshot_ref(&mut self, new_ref: ReferenceHash) {
        self.last_snapshot_ref = Some(new_ref);
        tracing::trace!(snap_ref = %hex::encode(&self.last_snapshot_ref.as_ref().unwrap().multihash[..4]), "snapshot_ref updated");
        debug_assert!(self.last_snapshot_ref.is_some());
    }

    pub(super) fn is_ignored(&self, path: &Path, is_dir: bool) -> bool {
        self.ignorer.is_ignored(path, is_dir)
    }

    pub(super) fn reload_ignorer(&mut self, root: &Path) {
        self.ignorer = super::ignore::Ignorer::new(root);
        tracing::trace!("ignorer reloaded");
    }

    pub(super) fn defer_meta(&mut self, deferred: DeferredMeta) {
        self.deferred_remote_metas.push(deferred);
        tracing::trace!(count = self.deferred_remote_metas.len(), "meta deferred");
        debug_assert!(!self.deferred_remote_metas.is_empty());
    }

    pub(super) fn has_deferred_metas(&self) -> bool {
        !self.deferred_remote_metas.is_empty()
    }

    /// Returns `true` if the suppression was present and consumed.
    pub(super) fn consume_suppression(&mut self, path_bytes: &[u8]) -> bool {
        let consumed = self.suppressed_deletions.remove(path_bytes);
        if consumed {
            tracing::trace!("suppressed deletion consumed");
        }
        debug_assert!(!self.suppressed_deletions.contains(path_bytes));
        consumed
    }

    pub(super) fn record_pending(&mut self, path: PathBuf, kind: WatcherChangeKind, is_dir: bool) {
        self.pending.insert(path, (Instant::now(), kind, is_dir));
        debug_assert!(!self.pending.is_empty());
    }

    pub(super) fn clear_pending(&mut self, path: &PathBuf) {
        self.pending.remove(path);
        debug_assert!(!self.pending.contains_key(path));
    }

    /// Atomically record the outcome of applying a remote deletion:
    /// suppress the watcher echo, advance the snapshot pointer, and clear any
    /// pending debounce entry for the deleted path.
    ///
    /// All I/O (objstore, snapstore, path_index) must be completed before calling
    /// this — the three field mutations are bundled so no intermediate state is
    /// observable by the next select! iteration.
    pub(super) fn record_deletion(
        &mut self,
        path_bytes: Vec<u8>,
        snap_ref: ReferenceHash,
        abs_path: Option<PathBuf>,
    ) {
        self.suppressed_deletions.insert(path_bytes);
        self.last_snapshot_ref = Some(snap_ref);
        if let Some(ref path) = abs_path {
            self.pending.remove(path);
        }
        tracing::trace!(
            snap_ref = %hex::encode(&self.last_snapshot_ref.as_ref().unwrap().multihash[..4]),
            suppressed = self.suppressed_deletions.len(),
            "deletion recorded",
        );
        debug_assert!(!self.suppressed_deletions.is_empty());
        debug_assert!(self.last_snapshot_ref.is_some());
        debug_assert!(abs_path.as_ref().map_or(true, |p| !self.pending.contains_key(p)));
    }

    /// Atomically record the outcome of applying a remote file: advance the
    /// snapshot pointer and clear any pending debounce entry for the path.
    pub(super) fn record_remote_arrival(
        &mut self,
        snap_ref: ReferenceHash,
        abs_path: Option<PathBuf>,
    ) {
        self.last_snapshot_ref = Some(snap_ref);
        if let Some(ref path) = abs_path {
            self.pending.remove(path);
        }
        tracing::trace!(
            snap_ref = %hex::encode(&self.last_snapshot_ref.as_ref().unwrap().multihash[..4]),
            "remote arrival recorded",
        );
        debug_assert!(self.last_snapshot_ref.is_some());
        debug_assert!(abs_path.as_ref().map_or(true, |p| !self.pending.contains_key(p)));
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
        tracing::trace!(
            requeued = to_requeue.len(),
            kept = self.deferred_remote_metas.len(),
            "deferred metas partitioned",
        );
        debug_assert!(self.deferred_remote_metas.iter().all(|d| !indexed_paths.contains(&d.meta.path)));
        to_requeue
    }
}
