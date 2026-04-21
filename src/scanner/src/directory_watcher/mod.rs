use std::path::PathBuf;

use notify::event::{ModifyKind, RemoveKind, RenameMode};
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// What happened to a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatcherChangeKind {
    /// The path was created or its content was modified.
    Modified,
    /// The path was deleted (or moved away from the watch root).
    Deleted,
}

/// A single, filtered filesystem change forwarded to the bucket task.
#[derive(Debug)]
pub struct WatcherChange {
    /// Absolute path of the affected file.
    pub path: PathBuf,
    pub kind: WatcherChangeKind,
    /// Whether the affected path is (or was) a directory.
    ///
    /// Captured at event time so that `Deleted` events carry the correct value
    /// even after the path no longer exists on disk.
    pub is_dir: bool,
}

/// Handle that keeps the underlying [`RecommendedWatcher`] alive.
///
/// Drop this to stop watching.
pub struct DirectoryWatcherHandle {
    _watcher: RecommendedWatcher,
}

/// Spawn a recursive filesystem watcher for `root`.
///
/// Filtered [`WatcherChange`]s are sent through `change_tx`.
/// The filter rules are:
/// - Only `Create`, data-level `Modify`, `Remove`, and rename events are forwarded.
/// - Paths inside `.librevault/` are always excluded.
/// - Rename events are decomposed: `Both` → Delete(from) + Modified(to);
///   `From` → Delete; `To` or `Other` → Modified.
/// - `try_send` is used so the watcher callback (which may run on a separate OS
///   thread) never blocks.  A full channel logs a warning and drops the event.
pub fn spawn_directory_watcher(
    root: PathBuf,
    change_tx: mpsc::Sender<WatcherChange>,
) -> DirectoryWatcherHandle {
    let meta_dir = root.join(".librevault");

    let mut watcher = notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
        let ev = match ev {
            Ok(e) => e,
            Err(e) => {
                warn!("Watcher error: {e}");
                return;
            }
        };

        // is_dir known from event kind for removals; otherwise probe the path
        // (which still exists for create/modify events).
        let changes: Vec<WatcherChange> = match &ev.kind {
            EventKind::Create(_) => ev
                .paths
                .iter()
                .map(|p| WatcherChange {
                    is_dir: p.is_dir(),
                    path: p.clone(),
                    kind: WatcherChangeKind::Modified,
                })
                .collect(),

            // `ModifyKind::Data` is emitted on Linux/macOS where inotify/FSEvents
            // distinguish data writes from metadata changes.  On Windows,
            // `ReadDirectoryChangesW` maps most changes to `ModifyKind::Any`, so
            // we treat that as a potential content change too — the mtime check in
            // the bucket filters spurious no-ops.
            EventKind::Modify(ModifyKind::Data(_)) | EventKind::Modify(ModifyKind::Any) => ev
                .paths
                .iter()
                .map(|p| WatcherChange {
                    is_dir: p.is_dir(),
                    path: p.clone(),
                    kind: WatcherChangeKind::Modified,
                })
                .collect(),

            EventKind::Modify(ModifyKind::Name(mode)) => match mode {
                RenameMode::Both if ev.paths.len() == 2 => {
                    // paths[1] is the destination (still exists); both paths
                    // are the same kind of entry (file→file or dir→dir).
                    let is_dir = ev.paths[1].is_dir();
                    vec![
                        WatcherChange { path: ev.paths[0].clone(), kind: WatcherChangeKind::Deleted, is_dir },
                        WatcherChange { path: ev.paths[1].clone(), kind: WatcherChangeKind::Modified, is_dir },
                    ]
                }
                RenameMode::From => ev
                    .paths
                    .iter()
                    // Path has already moved away; is_dir() is unreliable here.
                    // Default false — directory-specific patterns are an edge case
                    // and deleted dirs are skipped by the bucket if not indexed.
                    .map(|p| WatcherChange {
                        is_dir: false,
                        path: p.clone(),
                        kind: WatcherChangeKind::Deleted,
                    })
                    .collect(),
                // To, Other, or Both with unexpected path count → treat as modified
                _ => ev
                    .paths
                    .iter()
                    .map(|p| WatcherChange {
                        is_dir: p.is_dir(),
                        path: p.clone(),
                        kind: WatcherChangeKind::Modified,
                    })
                    .collect(),
            },

            EventKind::Remove(RemoveKind::File) => ev
                .paths
                .iter()
                .map(|p| WatcherChange { is_dir: false, path: p.clone(), kind: WatcherChangeKind::Deleted })
                .collect(),

            EventKind::Remove(RemoveKind::Folder) => ev
                .paths
                .iter()
                .map(|p| WatcherChange { is_dir: true, path: p.clone(), kind: WatcherChangeKind::Deleted })
                .collect(),

            EventKind::Remove(RemoveKind::Any) => ev
                .paths
                .iter()
                // Path is gone; is_dir() will likely return false — best effort.
                .map(|p| WatcherChange { is_dir: p.is_dir(), path: p.clone(), kind: WatcherChangeKind::Deleted })
                .collect(),

            _ => return,
        };

        for change in changes {
            if change.path.starts_with(&meta_dir) {
                continue;
            }
            debug!("Watcher: {:?} {:?}", change.kind, change.path);
            if change_tx.try_send(change).is_err() {
                warn!("Watcher change channel full — event dropped");
                break;
            }
        }
    })
    .expect("failed to create filesystem watcher");

    watcher
        .watch(&root, RecursiveMode::Recursive)
        .expect("failed to watch directory");

    DirectoryWatcherHandle { _watcher: watcher }
}
