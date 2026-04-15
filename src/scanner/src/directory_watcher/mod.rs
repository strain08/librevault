use std::path::PathBuf;

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use tracing::debug;

/// Spawns a filesystem watcher for `root`. The returned handle must be kept
/// alive for as long as watching is desired — dropping it stops the watcher.
pub struct DirectoryWatcherHandle {
    _watcher: RecommendedWatcher,
}

pub fn spawn_directory_watcher(root: PathBuf) -> DirectoryWatcherHandle {
    let mut watcher = notify::recommended_watcher(move |ev: notify::Result<notify::Event>| {
        debug!("Change detected: {ev:?}");
    })
    .expect("failed to create filesystem watcher");

    watcher
        .watch(&root, RecursiveMode::Recursive)
        .expect("failed to watch directory");

    DirectoryWatcherHandle { _watcher: watcher }
}
