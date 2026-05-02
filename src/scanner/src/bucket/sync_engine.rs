use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use hex;
use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::path::PointerPath;
use librevault_core::proto::object_metadata::{Content, ObjectType};
use librevault_core::proto::snapshot::Type as SnapshotType;
use librevault_core::proto::{ObjectMetadata, Snapshot};
use prost::Message as _;
use tracing::info;

use crate::conflict::{ConflictOutcome, Resolver, conflict_copy_path};
use crate::directory_watcher::{WatcherChange, WatcherChangeKind};
use crate::downloader::DownloaderCmd;
use crate::indexer::{IndexingEvent, IndexingTask, IndexingTaskKind, Policy};
use crate::p2p::P2PCmd;
use crate::rdb::RocksDBObjectCRUD;
use crate::signed_meta_storage::{path_id_of, revision_of};

use super::{BucketCmd, BucketContext, BucketState, DEBOUNCE_MS, DeferredMeta};

// ── Public outcome type ────────────────────────────────────────────────────────

/// Outcome returned by [`apply_remote_meta`].
pub(super) enum ApplyOutcome {
    Nothing,
    DeletionApplied(ObjectMetadata),
    ArrivalApplied(ObjectMetadata),
    Deferred,
}

// ── Dispatcher handlers ────────────────────────────────────────────────────────

pub(super) async fn on_cmd(cmd: BucketCmd, ctx: &BucketContext, state: &mut BucketState) {
    tracing::debug!(?cmd, "cmd");
    match cmd {
        BucketCmd::ReindexAll => {
            let paths = ctx.ms.list_dirty_paths();
            info!(
                paths = paths.len(),
                last_snapshot_ref = %state.snapshot_ref()
                    .map(|r| hex::encode(&r.multihash[..4]))
                    .unwrap_or_else(|| "None".into()),
                "ReindexAll",
            );
            for path in paths {
                if state.is_ignored(&path, path.is_dir()) {
                    continue;
                }
                let _ = ctx
                    .indexer
                    .cmd_tx
                    .send(IndexingTask {
                        kind: IndexingTaskKind::Index,
                        policy: Policy::Orphan,
                        root: ctx.root.clone(),
                        path,
                        min_revision: 0,
                    })
                    .await;
            }
        }

        BucketCmd::ApplyRemoteMeta {
            meta,
            all_peers_lwt_capable,
            remote_device_name,
            remote_short_peer_id,
        } => {
            let outcome = apply_remote_meta(
                ctx,
                state,
                meta.clone(),
                all_peers_lwt_capable,
                &remote_device_name,
                &remote_short_peer_id,
            )
            .await;
            match outcome {
                ApplyOutcome::Deferred => {
                    tracing::info!(
                        path = %hex::encode(&meta.path),
                        "ApplyRemoteMeta deferred (pending local edit)",
                    );
                    state.defer_meta(DeferredMeta {
                        meta,
                        all_peers_lwt_capable,
                        remote_device_name,
                        remote_short_peer_id,
                    });
                }
                ApplyOutcome::Nothing => {}
                ApplyOutcome::DeletionApplied(del_meta) => {
                    on_deletion_applied(del_meta, ctx, state).await;
                }
                ApplyOutcome::ArrivalApplied(meta) => {
                    on_remote_applied(meta, ctx, state).await;
                }
            }
        }

        BucketCmd::AssembleNow { meta } => {
            if let Err(e) = ctx.assembler.assemble(&meta).await {
                tracing::warn!("AssembleNow failed: {e}");
            } else {
                // §2.7 — assembly successful; record in path_index to skip echo-indexing
                // and incorporate into the local snapshot chain so our head advances.
                on_remote_applied(meta, ctx, state).await;
            }
        }

        BucketCmd::DumpState => {
            tracing::info!(
                root = %ctx.root.display(),
                last_snapshot_ref = ?state.snapshot_ref().map(|r| hex::encode(&r.multihash[..4])),
                deferred_count = state.deferred_remote_metas.len(),
                suppressed_deletions = state.suppressed_deletions.len(),
                "state dump",
            );
        }
    }
}

pub(super) async fn on_event(event: IndexingEvent, ctx: &BucketContext, state: &mut BucketState) {
    match event {
        IndexingEvent::SnapshotCreated {
            snapshot,
            objects,
            datastreams,
            chunks,
        } => {
            let new_ref = snapshot.reference().1;
            tracing::debug!(
                objects = objects.len(),
                snapshot_type = ?snapshot.r#type,
                snap_ref = ?new_ref,
                "event: SnapshotCreated",
            );


            ctx.snapstore.put_entity(&snapshot);
            for object in &objects {
                info!(
                    path = %hex::encode(&object.path),
                    object_type = ?object.r#type,
                    mtime = object.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
                    "snapshot object",
                );
                ctx.objstore.put_entity(object);
                let mtime_ns = object.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);
                // Always upsert — deletions set a revision watermark so re-created
                // files get min_revision > T_del, preventing false revision matches.
                ctx.path_index.upsert(&object.path, mtime_ns).await;
            }
            for ds in &datastreams {
                ctx.dss.put_entity(ds);
            }
            for chunk in &chunks {
                ctx.dss.put_chunk_md(chunk);
            }

            // Populate MaterializedFolder so OpenStorage can serve chunks via BlockRequest.
            for object in &objects {
                let (_, obj_refh) = object.reference();
                ctx.ms.assume_materialized(&obj_refh).await;
            }

            // Sign each object, store in SignedMetaStorage, announce via HaveMeta.
            if let (Some(sec), Some(fid), Some(p2p_tx)) =
                (&ctx.secret, &ctx.folder_id, &ctx.p2p_cmd_tx)
            {
                for object in &objects {
                    let meta_bytes = object.encode_to_vec();
                    if let Ok(signature) = sec.sign(&meta_bytes) {
                        let signed_meta = librevault_core::proto::SignedMeta {
                            meta: meta_bytes,
                            signature,
                        };
                        if let Some(ms) = &ctx.meta_store {
                            let pid = path_id_of(object);
                            let rev = revision_of(object);
                            ms.put(&pid, rev, &signed_meta);
                            tracing::debug!(
                                path_id = %hex::encode(&pid),
                                revision = rev,
                                "meta_store: stored signed meta",
                            );
                        }
                    }
                    let _ = p2p_tx.try_send(P2PCmd::PublishHaveMeta {
                        folder_id: fid.clone(),
                        path_revision: librevault_core::proto::PathRevision {
                            path_id: path_id_of(object),
                            revision: revision_of(object),
                        },
                        bitfield: vec![],
                    });
                }
                for chunk in &chunks {
                    if let Some(ct_refh) = &chunk.chunk {
                        let _ = p2p_tx.try_send(P2PCmd::PublishHaveChunk {
                            folder_id: fid.clone(),
                            ct_hash: ct_refh.multihash.clone(),
                        });
                    }
                }
            }

            state.set_snapshot_ref(new_ref);
            ctx.bucket_state_store
                .set_last_snapshot_ref(state.snapshot_ref())
                .await;

            // Re-queue any remote metas deferred while a local edit was in-flight.
            if state.has_deferred_metas() {
                let indexed_paths: HashSet<Vec<u8>> =
                    objects.iter().map(|o| o.path.clone()).collect();
                for d in state.take_deferred_for(&indexed_paths) {
                    info!(path = %hex::encode(&d.meta.path), "re-queuing deferred ApplyRemoteMeta");
                    let _ = ctx.cmd_tx.try_send(BucketCmd::ApplyRemoteMeta {
                        meta: d.meta,
                        all_peers_lwt_capable: d.all_peers_lwt_capable,
                        remote_device_name: d.remote_device_name,
                        remote_short_peer_id: d.remote_short_peer_id,
                    });
                }
            }
        }
    }
}

pub(super) fn on_watcher(change: WatcherChange, ctx: &BucketContext, state: &mut BucketState) {
    if let Ok(rel) = change.path.strip_prefix(&ctx.root) {
        if rel == Path::new(".librevaultignore") {
            info!(root = %ctx.root.display(), "reloading .librevaultignore");
            state.reload_ignorer(&ctx.root);
        }
    }
    tracing::debug!(kind = ?change.kind, path = ?change.path, is_dir = change.is_dir, "watcher event");
    state.record_pending(change.path, change.kind, change.is_dir);
}

pub(super) async fn on_tick(ctx: &BucketContext, state: &mut BucketState) {
    let debounce = Duration::from_millis(DEBOUNCE_MS);
    let now = Instant::now();
    let ready: Vec<(PathBuf, WatcherChangeKind, bool)> = state
        .pending
        .iter()
        .filter(|(_, (t, _, _))| now.duration_since(*t) >= debounce)
        .map(|(p, (_, k, d))| (p.clone(), *k, *d))
        .collect();
    for (path, kind, is_dir) in ready {
        state.clear_pending(&path);
        tracing::debug!(kind = ?kind, path = ?path, is_dir, "debounce ready");
        process_ready_change(&path, kind, is_dir, ctx, state).await;
    }
}

// ── Sub-handlers ───────────────────────────────────────────────────────────────

/// Record a remote deletion in the local snapshot chain, suppress its watcher
/// echo, run GC, and clear any pending debounce entry for the path.
async fn on_deletion_applied(
    del_meta: ObjectMetadata,
    ctx: &BucketContext,
    state: &mut BucketState,
) {
    let path_bytes = del_meta.path.clone();
    let del_mtime = del_meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);

    // ── All I/O first ─────────────────────────────────────────────────────────
    ctx.path_index.upsert(&path_bytes, del_mtime).await;

    let obj_ref = ctx.objstore.put_entity(&del_meta);
    let del_snap = Snapshot {
        parents: state.snapshot_ref().cloned().into_iter().collect(),
        r#type: SnapshotType::Delta as i32,
        object_md: vec![obj_ref],
        datastream: vec![],
    };
    let snap_ref = ctx.snapstore.put_entity(&del_snap);
    info!(snap_ref = %hex::encode(&snap_ref.multihash[..4]), "recorded remote deletion in snapshot chain");

    ctx.bucket_state_store
        .set_last_snapshot_ref(Some(&snap_ref))
        .await;

    if let Some(enc) = &ctx.enc_storage {
        let deleted = crate::gc::collect_enc_chunks(
            &ctx.snapstore,
            &ctx.objstore,
            &ctx.dss,
            enc,
            Some(&snap_ref),
        )
        .await;
        if deleted > 0 {
            info!(deleted, "GC removed orphaned enc chunks");
        }
    }

    let abs_path = PointerPath::from(path_bytes.clone()).as_path(Some(&ctx.root)).ok();

    // ── Atomic state transition ────────────────────────────────────────────────
    state.record_deletion(path_bytes, snap_ref, abs_path);
}

/// Record a remote file arrival in the local snapshot chain, update path_index
/// to skip echo-indexing, and clear any pending debounce entry.
async fn on_remote_applied(
    meta: ObjectMetadata,
    ctx: &BucketContext,
    state: &mut BucketState,
) {
    let path_bytes = meta.path.clone();
    let mtime = meta.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0);

    // ── All I/O first ─────────────────────────────────────────────────────────
    ctx.path_index.upsert(&path_bytes, mtime).await;

    let obj_ref = ctx.objstore.put_entity(&meta);
    let snap = Snapshot {
        parents: state.snapshot_ref().cloned().into_iter().collect(),
        r#type: SnapshotType::Delta as i32,
        object_md: vec![obj_ref],
        datastream: vec![],
    };
    let snap_ref = ctx.snapstore.put_entity(&snap);
    info!(
        path = %hex::encode(&path_bytes),
        snap_ref = %hex::encode(&snap_ref.multihash[..4]),
        "recorded remote version in snapshot chain"
    );

    ctx.bucket_state_store
        .set_last_snapshot_ref(Some(&snap_ref))
        .await;

    let abs_path = PointerPath::from(path_bytes.clone())
        .as_path(Some(&ctx.root))
        .ok();

    // ── Atomic state transition ────────────────────────────────────────────────
    state.record_remote_arrival(snap_ref, abs_path);
}

// ── Watcher logic ──────────────────────────────────────────────────────────────

async fn process_ready_change(
    path: &Path,
    kind: WatcherChangeKind,
    is_dir: bool,
    ctx: &BucketContext,
    state: &mut BucketState,
) {
    if state.is_ignored(path, is_dir) {
        tracing::debug!(path = ?path, "ignoring change");
        return;
    }

    let policy = match state.snapshot_ref() {
        Some(r) => Policy::SnapshotParent(r.clone()),
        None => Policy::Orphan,
    };

    match kind {
        WatcherChangeKind::Modified => {
            if path.is_dir() {
                let Ok(pp) = PointerPath::from_path(path, &ctx.root, true) else {
                    tracing::debug!(path = ?path, "PointerPath failed for dir");
                    return;
                };
                if ctx.path_index.get_mtime(&pp.into_vec()).await.is_none() {
                    tracing::debug!(path = ?path, "submitting directory for indexing");
                    let _ = ctx
                        .indexer
                        .cmd_tx
                        .send(IndexingTask {
                            kind: IndexingTaskKind::Index,
                            policy,
                            root: ctx.root.clone(),
                            path: path.to_path_buf(),
                            min_revision: 0,
                        })
                        .await;
                } else {
                    tracing::debug!(path = ?path, "directory already indexed, skipping");
                }
                return;
            }

            if !path.is_file() {
                tracing::debug!(path = ?path, "modified non-file, skipping");
                return;
            }

            if mtime_unchanged(path, ctx).await {
                tracing::debug!(path = ?path, "mtime unchanged, skipping");
                return;
            }

            let Ok(pp) = PointerPath::from_path(path, &ctx.root, true) else {
                tracing::debug!(path = ?path, "PointerPath failed for file");
                return;
            };

            tracing::debug!(path = ?path, "submitting file for indexing");
            let last_revision = ctx.path_index.get_mtime(&pp.into_vec()).await.unwrap_or(0);
            let _ = ctx
                .indexer
                .cmd_tx
                .send(IndexingTask {
                    kind: IndexingTaskKind::Index,
                    policy,
                    root: ctx.root.clone(),
                    path: path.to_path_buf(),
                    min_revision: last_revision + 1,
                })
                .await;
        }

        WatcherChangeKind::Deleted => {
            let Ok(pp) = PointerPath::from_path(path, &ctx.root, true) else {
                tracing::debug!(path = ?path, "PointerPath failed for deleted path");
                return;
            };
            let path_bytes = pp.into_vec();

            if state.consume_suppression(&path_bytes) {
                tracing::debug!(path = ?path, "suppressed deletion echo");
                return;
            }

            let Some(last_revision) = ctx.path_index.get_mtime(&path_bytes).await else {
                tracing::debug!(path = ?path, "deleted but not known, skipping");
                return;
            };

            tracing::debug!(path = ?path, "submitting deletion for indexing");
            let _ = ctx
                .indexer
                .cmd_tx
                .send(IndexingTask {
                    kind: IndexingTaskKind::Delete,
                    policy,
                    root: ctx.root.clone(),
                    path: path.to_path_buf(),
                    min_revision: last_revision + 1,
                })
                .await;
        }
    }
}

async fn mtime_unchanged(path: &Path, ctx: &BucketContext) -> bool {
    let current_mtime = match fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
    {
        Some(d) => d.as_nanos() as i64,
        None => return false,
    };

    let Ok(pp) = PointerPath::from_path(path, &ctx.root, true) else {
        return false;
    };

    match ctx.path_index.get_mtime(&pp.into_vec()).await {
        Some(stored) => stored == current_mtime,
        None => false,
    }
}

// ── Sync engine ────────────────────────────────────────────────────────────────

/// Assemble `meta` directly if all its chunks are already available locally, or
/// send it to the Downloader if any chunks still need to be fetched (§2.7).
///
/// Returns `true` if the assembly was initiated immediately and completed
/// synchronously (InlineData, Empty, or all chunks already in DB).
pub(super) async fn request_or_assemble(ctx: &BucketContext, meta: ObjectMetadata) -> bool {
    ctx.objstore.put_entity(&meta);

    match &meta.content {
        Some(Content::StreamRef(stream_ref)) => {
            if let Some(dl) = ctx.downloader_tx.as_ref() {
                let ds: librevault_core::proto::DataStream = match ctx.dss.get_entity(stream_ref) {
                    Some(d) => d,
                    None => {
                        if let Err(e) = ctx.assembler.assemble(&meta).await {
                            tracing::warn!("request_or_assemble: assemble failed: {e}");
                            return false;
                        }
                        return true;
                    }
                };
                let chunk_md_pairs: Vec<(Vec<u8>, librevault_core::proto::ChunkMetadata)> = ds
                    .chunk_md
                    .iter()
                    .filter_map(|refh| {
                        ctx.dss.get_chunk_md(refh).and_then(|cm| {
                            let ct_hash = cm.chunk.as_ref().map(|c| c.multihash.clone())?;
                            Some((ct_hash, cm))
                        })
                    })
                    .collect();

                if chunk_md_pairs.is_empty() {
                    if let Err(e) = ctx.assembler.assemble(&meta).await {
                        tracing::warn!("request_or_assemble: assemble (empty stream) failed: {e}");
                        return false;
                    }
                    return true;
                }

                let folder_id = ctx.folder_id.clone().unwrap_or_default();
                let _ = dl.try_send(DownloaderCmd::NeedChunks {
                    folder_id,
                    meta,
                    chunk_mds: chunk_md_pairs,
                });
                false
            } else {
                if let Err(e) = ctx.assembler.assemble(&meta).await {
                    tracing::warn!("request_or_assemble: assemble failed (no downloader): {e}");
                    return false;
                }
                true
            }
        }
        _ => {
            if let Err(e) = ctx.assembler.assemble(&meta).await {
                tracing::warn!("request_or_assemble: assemble failed: {e}");
                return false;
            }
            true
        }
    }
}

/// Apply a remote `ObjectMetadata` to disk after conflict detection (§2.6).
pub(super) async fn apply_remote_meta(
    ctx: &BucketContext,
    state: &BucketState,
    remote_meta: ObjectMetadata,
    all_peers_lwt_capable: bool,
    remote_device_name: &str,
    remote_short_peer_id: &str,
) -> ApplyOutcome {
    let remote_mtime = remote_meta
        .filetimes
        .as_ref()
        .map(|ft| ft.mtime)
        .unwrap_or(0);
    tracing::info!(
        path = %hex::encode(&remote_meta.path),
        remote_mtime,
        local_head = %state.snapshot_ref()
            .map(|r| hex::encode(&r.multihash[..4]))
            .unwrap_or_else(|| "None".into()),
        lwt_capable = all_peers_lwt_capable,
        "apply_remote_meta",
    );
    let outcome = ctx
        .detector
        .detect(state.snapshot_ref(), &remote_meta);

    match outcome {
        ConflictOutcome::Identical => {
            tracing::info!("apply_remote_meta: Identical, skipping");
            // If the file is absent from disk (e.g., deleted externally after a clean
            // sync), the content is the same but we still need to assemble it.
            let missing = PointerPath::from(remote_meta.path.clone())
                .as_path(Some(&ctx.root))
                .map(|p| !p.exists())
                .unwrap_or(false);
            if missing {
                tracing::info!("apply_remote_meta: Identical but file missing on disk — assembling");
                if request_or_assemble(ctx, remote_meta.clone()).await {
                    return ApplyOutcome::ArrivalApplied(remote_meta);
                }
            }
        }
        ConflictOutcome::LocalAhead => {
            tracing::info!(path = %hex::encode(&remote_meta.path), "apply_remote_meta: LocalAhead, skipping");
        }
        ConflictOutcome::NewPath => {
            if remote_meta.r#type != ObjectType::Directory as i32
                && has_pending_local_edit(ctx, &remote_meta.path).await
            {
                tracing::info!(path = %hex::encode(&remote_meta.path), "apply_remote_meta: NewPath deferred");
                return ApplyOutcome::Deferred;
            }
            tracing::info!("apply_remote_meta: NewPath, assembling");
            let is_deletion = remote_meta.r#type == ObjectType::Deleted as i32;
            if request_or_assemble(ctx, remote_meta.clone()).await {
                if is_deletion {
                    return ApplyOutcome::DeletionApplied(remote_meta);
                } else {
                    return ApplyOutcome::ArrivalApplied(remote_meta);
                }
            }
        }
        ConflictOutcome::NoConflict => {
            if remote_meta.r#type != ObjectType::Directory as i32
                && has_pending_local_edit(ctx, &remote_meta.path).await
            {
                tracing::info!(path = %hex::encode(&remote_meta.path), "apply_remote_meta: NoConflict deferred");
                return ApplyOutcome::Deferred;
            }
            tracing::info!("apply_remote_meta: NoConflict, assembling");
            let is_deletion = remote_meta.r#type == ObjectType::Deleted as i32;
            if request_or_assemble(ctx, remote_meta.clone()).await {
                if is_deletion {
                    return ApplyOutcome::DeletionApplied(remote_meta);
                } else {
                    return ApplyOutcome::ArrivalApplied(remote_meta);
                }
            }
        }
        ConflictOutcome::Conflict {
            local_meta,
            remote_meta: remote,
        } => {
            let remote_ref = remote.reference().1;
            let resolution = Resolver::new(all_peers_lwt_capable).resolve(local_meta, remote);
            let winner_ref = resolution.winner.reference().1;
            let remote_won = winner_ref == remote_ref;
            tracing::info!(
                strategy = ?resolution.strategy,
                remote_won,
                winner_mtime = resolution.winner.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
                loser_mtime  = resolution.loser.filetimes.as_ref().map(|ft| ft.mtime).unwrap_or(0),
                path = %hex::encode(&resolution.winner.path),
                "apply_remote_meta: Conflict resolved",
            );

            let abs_path =
                match PointerPath::from(resolution.winner.path.clone()).as_path(Some(&ctx.root)) {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::warn!("apply_remote_meta: invalid path bytes in winner");
                        return ApplyOutcome::Nothing;
                    }
                };

            if remote_won {
                let copy_path =
                    conflict_copy_path(&abs_path, &resolution.loser, &local_hostname(), "0000000");
                tracing::info!(copy_path = ?copy_path, "apply_remote_meta: remote wins, writing local conflict copy");
                if let Err(e) = ctx
                    .assembler
                    .write_conflict_copy(&abs_path, &copy_path)
                    .await
                {
                    tracing::warn!("apply_remote_meta: write conflict copy failed: {e}");
                }
                let is_deletion = resolution.winner.r#type == ObjectType::Deleted as i32;
                let winner = resolution.winner;
                if request_or_assemble(ctx, winner.clone()).await {
                    if is_deletion {
                        return ApplyOutcome::DeletionApplied(winner);
                    } else {
                        return ApplyOutcome::ArrivalApplied(winner);
                    }
                }
            } else {
                let copy_path = conflict_copy_path(
                    &abs_path,
                    &resolution.loser,
                    remote_device_name,
                    remote_short_peer_id,
                );
                tracing::info!(copy_path = ?copy_path, "apply_remote_meta: local wins, writing remote conflict copy");
                if let Err(e) = ctx
                    .assembler
                    .assemble_conflict_copy(&resolution.loser, &copy_path)
                    .await
                {
                    tracing::warn!("apply_remote_meta: write remote conflict copy failed: {e}");
                }
            }
        }
    }
    ApplyOutcome::Nothing
}

/// Return `true` when the local file exists on disk and either has never been
/// indexed or its disk mtime is ahead of the path index.
pub(super) async fn has_pending_local_edit(ctx: &BucketContext, path_bytes: &[u8]) -> bool {
    let abs_path = match PointerPath::from(path_bytes.to_vec()).as_path(Some(&ctx.root)) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let disk_mtime = match fs::metadata(&abs_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
    {
        Some(d) => d.as_nanos() as i64,
        None => return false,
    };
    match ctx.path_index.get_mtime(path_bytes).await {
        None => true,
        Some(stored) => disk_mtime > stored,
    }
}

// ── Utilities ──────────────────────────────────────────────────────────────────

fn local_hostname() -> String {
    #[cfg(target_os = "windows")]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "local".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var("HOSTNAME").unwrap_or_else(|_| {
            let mut buf = [0u8; 256];
            // SAFETY: gethostname writes at most buf.len() bytes into a valid pointer.
            let ret =
                unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
            if ret == 0 {
                let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                String::from_utf8_lossy(&buf[..end]).to_string()
            } else {
                "local".to_string()
            }
        })
    }
}
