//! Conflict detection and resolution for concurrent file modifications.
//!
//! # Detection
//!
//! [`ConflictDetector::detect`] walks the local Snapshot DAG from the current
//! bucket head to classify incoming remote `ObjectMetadata`:
//!
//! - [`ConflictOutcome::Identical`]   — same content hash, skip.
//! - [`ConflictOutcome::NewPath`]     — path never seen locally, apply safely.
//! - [`ConflictOutcome::LocalAhead`]  — remote version is already in our local history (stale).
//! - [`ConflictOutcome::NoConflict`]  — remote is a clean update from our current version.
//! - [`ConflictOutcome::Conflict`]    — both sides independently modified.
//!
//! # Resolution
//!
//! [`Resolver::resolve`] selects a winner and loser from a detected conflict:
//!
//! - **LWT** (last-write-wins): used when all authenticated peers advertise
//!   both `TIME_TRUSTED` and `MTIME_PRECISE` capabilities.  Higher mtime wins.
//! - **Hash-order fallback**: used when any peer lacks a capability flag.
//!   The version whose reference-hash bytes are lexicographically smaller wins.
//!   Deterministic across all nodes; does not depend on clocks.
//!
//! # Conflict copies
//!
//! [`conflict_copy_path`] produces the losing version's filesystem path in the
//! format `<stem>.conflicted.<YYYYMMDDTHHmmss>.<device_name>-<short_peer_id>.<ext>`.
//!
//! # Limitations
//!
//! Full clock-independent detection requires the remote peer to include its
//! snapshot parent chain, which is not yet part of the wire protocol.  The
//! current implementation uses mtime comparison as a heuristic for the
//! "remote not in local history" case.  When snapshot exchange is added
//! (future phase), the mtime fallback can be removed.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::proto::{ObjectMetadata, ReferenceHash};
use tracing::debug;

use crate::object_storage::ObjectMetadataStorage;
use crate::rdb::RocksDBObjectCRUD;
use crate::snapshot_storage::SnapshotStorage;

// ── Outcome types ─────────────────────────────────────────────────────────────

/// Classification returned by [`ConflictDetector::detect`].
#[derive(Debug)]
pub enum ConflictOutcome {
    /// Local and remote versions have identical content — no work needed.
    Identical,
    /// The path has never been locally indexed — apply the remote version directly.
    NewPath,
    /// The remote version is already present in our local snapshot history;
    /// our local state is ahead.  Skip.
    LocalAhead,
    /// No conflict: the remote is a clean forward update from our current version.
    NoConflict,
    /// Both sides have independently modified the file since a shared base version.
    Conflict {
        local_meta: ObjectMetadata,
        remote_meta: ObjectMetadata,
    },
}

/// Which strategy was used to pick the winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionStrategy {
    /// Last-write-wins: the snapshot with the higher mtime is canonical.
    Lwt,
    /// Hash-order fallback: the version whose reference-hash bytes are
    /// lexicographically smaller wins.  Deterministic without any clock signal.
    HashOrder,
}

/// Result of [`Resolver::resolve`].
#[derive(Debug)]
pub struct Resolution {
    /// The version that replaces the target path.
    pub winner: ObjectMetadata,
    /// The version that becomes the conflict copy.
    pub loser: ObjectMetadata,
    /// Strategy that was applied to pick the winner.
    pub strategy: ResolutionStrategy,
}

// ── ConflictDetector ──────────────────────────────────────────────────────────

/// Detects conflicts by walking the local Snapshot DAG.
///
/// One `ConflictDetector` per bucket, held behind `Arc`.  All methods are
/// synchronous (RocksDB reads).
pub struct ConflictDetector {
    snapstore: Arc<SnapshotStorage>,
    objstore: Arc<ObjectMetadataStorage>,
}

impl ConflictDetector {
    pub fn new(snapstore: Arc<SnapshotStorage>, objstore: Arc<ObjectMetadataStorage>) -> Self {
        Self { snapstore, objstore }
    }

    /// Detect whether `remote_meta` conflicts with the local snapshot chain.
    ///
    /// `local_head` is `BucketState::last_snapshot_ref` — `None` means the
    /// bucket has no snapshots yet.
    pub fn detect(
        &self,
        local_head: Option<&ReferenceHash>,
        remote_meta: &ObjectMetadata,
    ) -> ConflictOutcome {
        let path = &remote_meta.path;
        let path_hex = hex::encode(path);
        let (_, remote_ref) = remote_meta.reference();

        let Some(local_latest) = self.latest_for_path(local_head, path) else {
            debug!("[conflict::detect] path={path_hex} → NewPath (no local history)");
            return ConflictOutcome::NewPath;
        };

        let (_, local_ref) = local_latest.reference();
        if local_ref == remote_ref {
            debug!("[conflict::detect] path={path_hex} → Identical");
            return ConflictOutcome::Identical;
        }

        if local_latest.content.is_some() && local_latest.content == remote_meta.content {
            debug!("[conflict::detect] path={path_hex} → Identical content");
            return ConflictOutcome::Identical;
        }

        let local_history = self.history_refs_for_path(local_head, path);
        if local_history.contains(&remote_ref) {
            debug!("[conflict::detect] path={path_hex} → LocalAhead (remote ref in local history)");
            return ConflictOutcome::LocalAhead;
        }

        // Remote version is not in our history.  Determine conflict vs. clean update.
        //
        // Heuristic: find the most recent local version whose mtime ≤ remote mtime;
        // if that ancestor IS our current local head, the remote started from our
        // state → no conflict.  If we've moved ahead of that ancestor, both sides
        // independently modified → conflict.
        let remote_mtime = remote_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
        let local_mtime = local_latest.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);

        debug!(
            "[conflict::detect] path={path_hex} remote_mtime={remote_mtime} local_mtime={local_mtime} \
             local_head={} local_history_len={}",
            local_head.map(|r| hex::encode(&r.multihash[..4])).unwrap_or_else(|| "None".into()),
            local_history.len(),
        );

        let all_versions = self.all_versions_for_path(local_head, path);
        let best_ancestor = all_versions
            .iter()
            .filter(|v| v.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0) <= remote_mtime)
            .max_by_key(|v| v.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0))
            .cloned();

        debug!(
            "[conflict::detect] path={path_hex} all_versions_count={} best_ancestor_mtime={:?}",
            all_versions.len(),
            best_ancestor.as_ref().and_then(|v| v.filetimes.as_ref()).map(|ft| ft.mtime),
        );

        match best_ancestor {
            None => {
                // No local version is old enough to be an ancestor of the remote.
                // Both sides independently started from a point before we have any
                // local history → this is a conflict, not local-ahead.
                // (LocalAhead is already handled above via history_refs_for_path.)
                debug!("[conflict::detect] path={path_hex} → Conflict (no shared ancestor — both sides created independently)");
                ConflictOutcome::Conflict {
                    local_meta: local_latest,
                    remote_meta: remote_meta.clone(),
                }
            }
            Some(ancestor) => {
                let (_, ancestor_ref) = ancestor.reference();
                // If our current local version IS the ancestor and remote is strictly
                // newer, the remote is a clean update — no conflict.
                if ancestor_ref == local_ref && remote_mtime > local_mtime {
                    debug!("[conflict::detect] path={path_hex} → NoConflict (remote is clean forward update)");
                    ConflictOutcome::NoConflict
                } else {
                    debug!("[conflict::detect] path={path_hex} → Conflict (both sides independently modified)");
                    ConflictOutcome::Conflict {
                        local_meta: local_latest,
                        remote_meta: remote_meta.clone(),
                    }
                }
            }
        }
    }

    /// Return the most recent `ObjectMetadata` for `path`, walking BFS from `head`.
    ///
    /// BFS visits snapshots in recency order (head first), so the first match
    /// for `path` is the latest version.
    fn latest_for_path(&self, head: Option<&ReferenceHash>, path: &[u8]) -> Option<ObjectMetadata> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        if let Some(h) = head {
            queue.push_back(h.clone());
        }
        while let Some(snap_ref) = queue.pop_front() {
            if !visited.insert(snap_ref.clone()) {
                continue;
            }
            let Some(snapshot) = self.snapstore.get_entity(&snap_ref) else { continue };
            for obj_ref in &snapshot.object_md {
                let Some(obj) = self.objstore.get_entity(obj_ref) else { continue };
                if obj.path == path {
                    return Some(obj);
                }
            }
            for parent_ref in &snapshot.parents {
                queue.push_back(parent_ref.clone());
            }
        }
        None
    }

    /// Collect the reference hashes of every `ObjectMetadata` for `path` across
    /// the full local snapshot history reachable from `head`.
    fn history_refs_for_path(
        &self,
        head: Option<&ReferenceHash>,
        path: &[u8],
    ) -> HashSet<ReferenceHash> {
        self.all_versions_for_path(head, path)
            .into_iter()
            .map(|obj| obj.reference().1)
            .collect()
    }

    /// Walk the entire local snapshot DAG from `head` and return every
    /// `ObjectMetadata` whose `path` matches, in BFS order (newest first).
    fn all_versions_for_path(
        &self,
        head: Option<&ReferenceHash>,
        path: &[u8],
    ) -> Vec<ObjectMetadata> {
        let mut result = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        if let Some(h) = head {
            queue.push_back(h.clone());
        }
        while let Some(snap_ref) = queue.pop_front() {
            if !visited.insert(snap_ref.clone()) {
                continue;
            }
            let Some(snapshot) = self.snapstore.get_entity(&snap_ref) else { continue };
            for obj_ref in &snapshot.object_md {
                let Some(obj) = self.objstore.get_entity(obj_ref) else { continue };
                if obj.path == path {
                    result.push(obj);
                }
            }
            for parent_ref in &snapshot.parents {
                queue.push_back(parent_ref.clone());
            }
        }
        result
    }
}

// ── Resolver ──────────────────────────────────────────────────────────────────

/// Resolves a detected conflict into a winner and a loser.
///
/// Create one `Resolver` per resolution event, supplying the current
/// capability state of all authenticated peers.
pub struct Resolver {
    /// True when every authenticated peer for the folder advertises both
    /// `TIME_TRUSTED` and `MTIME_PRECISE` capabilities.
    all_peers_lwt_capable: bool,
}

impl Resolver {
    pub fn new(all_peers_lwt_capable: bool) -> Self {
        Self { all_peers_lwt_capable }
    }

    /// Apply the active strategy and return a [`Resolution`].
    pub fn resolve(&self, local_meta: ObjectMetadata, remote_meta: ObjectMetadata) -> Resolution {
        let strategy = if self.all_peers_lwt_capable {
            ResolutionStrategy::Lwt
        } else {
            ResolutionStrategy::HashOrder
        };

        let (winner, loser) = match strategy {
            ResolutionStrategy::Lwt => {
                let local_mtime = local_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
                let remote_mtime = remote_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
                if remote_mtime > local_mtime {
                    (remote_meta, local_meta)
                } else {
                    (local_meta, remote_meta)
                }
            }
            ResolutionStrategy::HashOrder => {
                let local_ref = local_meta.reference().1;
                let remote_ref = remote_meta.reference().1;
                // Lower multihash bytes wins (lexicographic order).
                if remote_ref.multihash < local_ref.multihash {
                    (remote_meta, local_meta)
                } else {
                    (local_meta, remote_meta)
                }
            }
        };

        Resolution { winner, loser, strategy }
    }
}

// ── Conflict copy naming ───────────────────────────────────────────────────────

/// Build the filesystem path for a conflict copy of the losing version.
///
/// Format: `<stem>.conflicted.<YYYYMMDDTHHmmss>.<device_name>-<short_peer_id>.<ext>`
///
/// - `original_abs_path` — absolute path of the canonical (winning) file.
/// - `losing_meta`       — `ObjectMetadata` of the losing version.  Its
///   `filetimes.mtime` is used to derive the timestamp component so that both
///   nodes produce the same conflict-copy filename independently.
/// - `device_name`       — human-readable label of the losing node's device.
/// - `short_peer_id`     — first 7 hex characters of the losing node's libp2p `PeerId`.
pub fn conflict_copy_path(
    original_abs_path: &Path,
    losing_meta: &ObjectMetadata,
    device_name: &str,
    short_peer_id: &str,
) -> PathBuf {
    let mtime_ns = losing_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
    let ts = mtime_to_ts(mtime_ns);
    let stem = original_abs_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let ext = original_abs_path.extension().and_then(|s| s.to_str());
    let parent = original_abs_path.parent().unwrap_or(Path::new("."));

    let name = match ext {
        Some(e) => format!("{stem}.conflicted.{ts}.{device_name}-{short_peer_id}.{e}"),
        None    => format!("{stem}.conflicted.{ts}.{device_name}-{short_peer_id}"),
    };
    parent.join(name)
}

// ── Timestamp formatting ───────────────────────────────────────────────────────

/// Format nanoseconds-since-Unix-epoch as `YYYYMMDDTHHmmss` (UTC, second precision).
///
/// Pre-epoch (negative) values are clamped to `19700101T000000`.
pub(crate) fn mtime_to_ts(mtime_ns: i64) -> String {
    let secs = (mtime_ns / 1_000_000_000).max(0) as u64;
    let (y, mo, d, h, mi, s) = unix_secs_to_ymd_hms(secs);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}")
}

/// Decompose Unix seconds into `(year, month, day, hour, minute, second)` UTC.
fn unix_secs_to_ymd_hms(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let hour = ((secs % 86400) / 3600) as u32;
    let min  = ((secs % 3600) / 60) as u32;
    let sec  = (secs % 60) as u32;

    let mut days = (secs / 86400) as u32;
    let mut year = 1970u32;
    loop {
        let dy = if is_leap(year) { 366 } else { 365 };
        if days < dy {
            break;
        }
        days -= dy;
        year += 1;
    }

    let month_lengths: [u32; 12] = [
        31, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30,
        31, 31, 30, 31, 30, 31,
    ];
    let mut month = 1u32;
    for &ml in &month_lengths {
        if days < ml {
            break;
        }
        days -= ml;
        month += 1;
    }

    (year, month, days + 1, hour, min, sec)
}

fn is_leap(y: u32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use librevault_core::indexer::reference::ReferenceMaker;
    use librevault_core::proto::object_metadata::{FileTimes, ObjectType};
    use librevault_core::proto::{ObjectMetadata, ReferenceHash, Snapshot};
    use librevault_core::proto::snapshot::Type as SnapshotType;
    use rocksdb::{Options, DB};
    use tempfile::TempDir;

    use super::*;
    use crate::object_storage::ObjectMetadataStorage;
    use crate::rdb::RocksDBObjectCRUD;
    use crate::snapshot_storage::SnapshotStorage;

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn open_stores(dir: &std::path::Path) -> (Arc<SnapshotStorage>, Arc<ObjectMetadataStorage>) {
        let mut opts = Options::default();
        opts.create_if_missing(true);
        let db = Arc::new(DB::open(&opts, dir).unwrap());
        (
            Arc::new(SnapshotStorage::new(db.clone())),
            Arc::new(ObjectMetadataStorage::new(db)),
        )
    }

    fn make_meta(path: &[u8], mtime: i64, content_tag: u8) -> ObjectMetadata {
        ObjectMetadata {
            r#type: ObjectType::File as i32,
            path: path.to_vec(),
            filetimes: Some(FileTimes { mtime, atime: 0, crtime: 0 }),
            // Use the content_tag byte to make otherwise-identical metas distinguishable.
            mode: Some(content_tag as u32),
            ..Default::default()
        }
    }

    /// Store an `ObjectMetadata` in `objstore` and create a DELTA snapshot
    /// referencing it with `parents`.  Returns the snapshot's reference hash.
    fn store_snapshot(
        snapstore: &SnapshotStorage,
        objstore: &ObjectMetadataStorage,
        parents: Vec<ReferenceHash>,
        meta: &ObjectMetadata,
    ) -> ReferenceHash {
        let obj_ref = objstore.put_entity(meta);
        let snap = Snapshot {
            parents,
            r#type: SnapshotType::Delta as i32,
            object_md: vec![obj_ref],
            datastream: vec![],
        };
        snapstore.put_entity(&snap)
    }

    fn detector(snapstore: Arc<SnapshotStorage>, objstore: Arc<ObjectMetadataStorage>) -> ConflictDetector {
        ConflictDetector::new(snapstore, objstore)
    }

    // ── Detection tests ───────────────────────────────────────────────────────

    #[test]
    fn new_path_when_no_local_history() {
        let dir = TempDir::new().unwrap();
        let (ss, os) = open_stores(dir.path());
        let d = detector(ss, os);
        let remote = make_meta(b"file.txt", 100, 1);
        assert!(matches!(d.detect(None, &remote), ConflictOutcome::NewPath));
    }

    #[test]
    fn identical_content_is_skipped() {
        let dir = TempDir::new().unwrap();
        let (ss, os) = open_stores(dir.path());
        let meta = make_meta(b"file.txt", 100, 1);
        let head = store_snapshot(&ss, &os, vec![], &meta);
        let d = detector(ss, os);
        // Remote sends the exact same ObjectMetadata.
        assert!(matches!(d.detect(Some(&head), &meta), ConflictOutcome::Identical));
    }

    #[test]
    fn stale_remote_returns_local_ahead() {
        let dir = TempDir::new().unwrap();
        let (ss, os) = open_stores(dir.path());
        let v1 = make_meta(b"file.txt", 100, 1);
        let v2 = make_meta(b"file.txt", 200, 2);
        let snap1 = store_snapshot(&ss, &os, vec![], &v1);
        let _snap2 = store_snapshot(&ss, &os, vec![snap1.clone()], &v2);
        let snap2_ref = _snap2;
        let d = detector(ss, os);
        // Remote sends v1 — which is already in our history.
        assert!(matches!(d.detect(Some(&snap2_ref), &v1), ConflictOutcome::LocalAhead));
    }

    #[test]
    fn clean_update_no_conflict() {
        let dir = TempDir::new().unwrap();
        let (ss, os) = open_stores(dir.path());
        let v1 = make_meta(b"doc.txt", 100, 1);
        let head = store_snapshot(&ss, &os, vec![], &v1);
        let d = detector(ss, os);
        // Remote sends a new version with higher mtime — clean update from v1.
        let v2 = make_meta(b"doc.txt", 200, 2);
        assert!(matches!(d.detect(Some(&head), &v2), ConflictOutcome::NoConflict));
    }

    #[test]
    fn both_modified_is_conflict() {
        let dir = TempDir::new().unwrap();
        let (ss, os) = open_stores(dir.path());
        // Shared base: v1 at mtime 100.
        let v1 = make_meta(b"notes.txt", 100, 1);
        let snap1 = store_snapshot(&ss, &os, vec![], &v1);
        // We locally modified to v2 at mtime 150.
        let v2_local = make_meta(b"notes.txt", 150, 2);
        let head = store_snapshot(&ss, &os, vec![snap1], &v2_local);
        let d = detector(ss, os);
        // Remote also modified from v1, producing v2_remote at mtime 130.
        // (remote_mtime=130 < local_mtime=150 → both diverged from ancestor at 100)
        let v2_remote = make_meta(b"notes.txt", 130, 3);
        assert!(matches!(d.detect(Some(&head), &v2_remote), ConflictOutcome::Conflict { .. }));
    }

    #[test]
    fn no_local_snapshots_new_path() {
        let dir = TempDir::new().unwrap();
        let (ss, os) = open_stores(dir.path());
        let d = detector(ss, os);
        let remote = make_meta(b"new_file.txt", 500, 1);
        assert!(matches!(d.detect(None, &remote), ConflictOutcome::NewPath));
    }

    // ── Resolution tests ──────────────────────────────────────────────────────

    #[test]
    fn lwt_picks_higher_mtime_as_winner() {
        let local  = make_meta(b"f.txt", 100, 1);
        let remote = make_meta(b"f.txt", 200, 2);
        let r = Resolver::new(true).resolve(local.clone(), remote.clone());
        assert_eq!(r.strategy, ResolutionStrategy::Lwt);
        assert_eq!(r.winner.filetimes.as_ref().unwrap().mtime, 200);
        assert_eq!(r.loser.filetimes.as_ref().unwrap().mtime, 100);
    }

    #[test]
    fn lwt_local_wins_when_higher_mtime() {
        let local  = make_meta(b"f.txt", 300, 1);
        let remote = make_meta(b"f.txt", 200, 2);
        let r = Resolver::new(true).resolve(local.clone(), remote.clone());
        assert_eq!(r.winner.filetimes.as_ref().unwrap().mtime, 300);
    }

    #[test]
    fn hash_order_is_deterministic() {
        let local  = make_meta(b"f.txt", 100, 1);
        let remote = make_meta(b"f.txt", 100, 2);
        let r1 = Resolver::new(false).resolve(local.clone(), remote.clone());
        let r2 = Resolver::new(false).resolve(local.clone(), remote.clone());
        // Both calls must pick the same winner.
        assert_eq!(r1.winner.mode, r2.winner.mode);
        assert_eq!(r1.strategy, ResolutionStrategy::HashOrder);
    }

    #[test]
    fn hash_order_lower_multihash_wins() {
        let a = make_meta(b"f.txt", 100, 1);
        let b = make_meta(b"f.txt", 100, 2);
        let a_ref = a.reference().1;
        let b_ref = b.reference().1;
        let r = Resolver::new(false).resolve(a.clone(), b.clone());
        if a_ref.multihash < b_ref.multihash {
            assert_eq!(r.winner.mode, a.mode);
        } else {
            assert_eq!(r.winner.mode, b.mode);
        }
    }

    // ── Conflict copy naming tests ────────────────────────────────────────────

    #[test]
    fn conflict_copy_path_with_extension() {
        let meta = make_meta(b"doc.txt", 1_745_784_000_000_000_000i64, 1); // ~2025-04-27
        let p = conflict_copy_path(
            Path::new("/sync/doc.txt"),
            &meta,
            "laptop",
            "a3f9c12",
        );
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("doc.conflicted."), "unexpected name: {name}");
        assert!(name.ends_with(".txt"), "must keep .txt extension: {name}");
        assert!(name.contains("laptop-a3f9c12"), "must include device-peerid: {name}");
    }

    #[test]
    fn conflict_copy_path_no_extension() {
        let meta = make_meta(b"Makefile", 0, 1);
        let p = conflict_copy_path(
            Path::new("/sync/Makefile"),
            &meta,
            "host",
            "0000000",
        );
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("Makefile.conflicted."), "unexpected: {name}");
        assert!(!name.ends_with('.'), "must not end with dot: {name}");
    }

    #[test]
    fn mtime_to_ts_epoch() {
        assert_eq!(mtime_to_ts(0), "19700101T000000");
    }

    #[test]
    fn mtime_to_ts_known_date() {
        // 2026-04-17 12:00:00 UTC:
        //   2026-01-01 = 1_767_225_600 s
        //   + 106 days (Jan31+Feb28+Mar31+Apr17) * 86400 = 9_158_400 s
        //   + 12 h * 3600 = 43_200 s
        //   = 1_776_427_200 s
        let ns = 1_776_427_200i64 * 1_000_000_000;
        let ts = mtime_to_ts(ns);
        assert_eq!(ts, "20260417T120000");
    }

    #[test]
    fn mtime_to_ts_negative_clamped_to_epoch() {
        assert_eq!(mtime_to_ts(-1_000_000_000), "19700101T000000");
    }
}
