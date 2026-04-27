use std::collections::HashSet;

use librevault_core::proto::object_metadata::Content;
use librevault_core::proto::{DataStream, ReferenceHash};
use tracing::info;

use crate::chunkstorage::enc::EncStorage;
use crate::datastream_storage::DataStreamStorage;
use crate::object_storage::ObjectMetadataStorage;
use crate::rdb::RocksDBObjectCRUD;
use crate::snapshot_storage::SnapshotStorage;

/// Mark-and-sweep GC over [`EncStorage`].
///
/// Walks the full snapshot chain from `head`, collects all chunk-metadata
/// reference hashes that are reachable, then deletes every entry in
/// `EncStorage` that has no reachable reference.  Returns the count of
/// deleted chunks.
pub async fn collect_enc_chunks(
    snapstore: &SnapshotStorage,
    objstore: &ObjectMetadataStorage,
    dss: &DataStreamStorage,
    enc: &EncStorage,
    head: Option<&ReferenceHash>,
) -> usize {
    // Mark phase — BFS through full snapshot chain.
    let mut live: HashSet<Vec<u8>> = HashSet::new();

    if let Some(head_ref) = head {
        let mut visited_snaps: HashSet<Vec<u8>> = HashSet::new();
        // Tracks which paths have been resolved to their newest version.
        // BFS processes newer snapshots before older parents, so the first
        // time we see a path_id it is always the latest version of that path.
        // If the latest version is Deleted/Empty, we skip it here and also
        // skip its StreamRef in any older parent snapshot — those chunks are dead.
        let mut seen_paths: HashSet<Vec<u8>> = HashSet::new();
        let mut queue = vec![head_ref.clone()];

        while let Some(snap_ref) = queue.pop() {
            if !visited_snaps.insert(snap_ref.multihash.clone()) {
                continue;
            }
            let snap = match snapstore.get_entity(&snap_ref) {
                Some(s) => s,
                None => continue,
            };
            for parent in &snap.parents {
                queue.push(parent.clone());
            }
            for obj_ref in &snap.object_md {
                let obj = match objstore.get_entity(obj_ref) {
                    Some(o) => o,
                    None => continue,
                };
                // Skip older versions of paths already resolved by a newer snapshot.
                if !seen_paths.insert(obj.path.clone()) {
                    continue;
                }
                // Only the newest (first-seen) version contributes chunks.
                // Deleted/Empty/InlineData objects have no StreamRef → no chunks added.
                if let Some(Content::StreamRef(stream_ref)) = &obj.content {
                    let ds: Option<DataStream> = dss.get_entity(stream_ref);
                    if let Some(ds) = ds {
                        for chunk_md_ref in &ds.chunk_md {
                            live.insert(chunk_md_ref.multihash.clone());
                        }
                    }
                }
            }
        }
    }

    // Sweep phase — delete any EncStorage entry not in the live set.
    let all_refs = enc.iter_all_refs();
    let examined = all_refs.len();
    let mut deleted = 0usize;

    for enc_ref in &all_refs {
        if !live.contains(&enc_ref.multihash) {
            if enc.delete(enc_ref).is_ok() {
                deleted += 1;
            }
        }
    }

    info!(
        "[gc] examined {examined} enc chunks, deleted {deleted} orphans ({} live)",
        live.len()
    );
    deleted
}
