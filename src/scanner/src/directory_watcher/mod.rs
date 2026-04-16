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

        let changes: Vec<(PathBuf, WatcherChangeKind)> = match &ev.kind {
            EventKind::Create(_) => ev
                .paths
                .iter()
                .map(|p| (p.clone(), WatcherChangeKind::Modified))
                .collect(),

            EventKind::Modify(ModifyKind::Data(_)) => ev
                .paths
                .iter()
                .map(|p| (p.clone(), WatcherChangeKind::Modified))
                .collect(),

            EventKind::Modify(ModifyKind::Name(mode)) => match mode {
                RenameMode::Both if ev.paths.len() == 2 => vec![
                    (ev.paths[0].clone(), WatcherChangeKind::Deleted),
                    (ev.paths[1].clone(), WatcherChangeKind::Modified),
                ],
                RenameMode::From => ev
                    .paths
                    .iter()
                    .map(|p| (p.clone(), WatcherChangeKind::Deleted))
                    .collect(),
                // To, Other, or Both with unexpected path count → treat as modified
                _ => ev
                    .paths
                    .iter()
                    .map(|p| (p.clone(), WatcherChangeKind::Modified))
                    .collect(),
            },

            EventKind::Remove(RemoveKind::File) | EventKind::Remove(RemoveKind::Any) => ev
                .paths
                .iter()
                .map(|p| (p.clone(), WatcherChangeKind::Deleted))
                .collect(),

            _ => return,
        };

        for (path, kind) in changes {
            if path.starts_with(&meta_dir) {
                continue;
            }
            debug!("Watcher: {kind:?} {path:?}");
            if change_tx
                .try_send(WatcherChange { path, kind })
                .is_err()
            {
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
