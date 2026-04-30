//! Per-file indexing worker.
//!
//! [`run_indexer_task`] is the unit of work executed by `IndexerPool`.  For
//! each file it:
//! 1. Reads [`ObjectMetadata`] from the filesystem.
//! 2. For regular files, splits content into CDC chunks
//!    (min 128 KiB / avg 512 KiB / max 2 MiB) using FastCDC.
//! 3. Deduplicates chunks against the materialized folder via plaintext hash
//!    lookup (in-task cache → SQLite → new chunk).
//! 4. Builds a [`DataStream`] referencing the chunk list.
//! 5. Sends an [`IndexingTaskResult`] back to the bucket indexer.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read};

use fastcdc::v2020::StreamCDC;
use librevault_core::encryption::{EncryptedDataExt, Initialize};
use librevault_core::indexer::chunk_metadata::ChunkMetadataIndexer;
use librevault_core::indexer::object_metadata::ObjectMetadataIndexer;
use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::path::PointerPath;
use librevault_core::proto::encryption_metadata::{AesGcmSivAlgorithm, Algorithm};
use librevault_core::proto::object_metadata::{Content, ObjectType};
use librevault_core::proto::{
    ChunkMetadata, DataStream, EncryptedData, EncryptionMetadata, ObjectMetadata, ReferenceHash,
};
use tracing::{debug, warn, Instrument, Level, span};

use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;
use crate::indexer::preset::IndexerPreset;
use crate::indexer::{IndexingTaskKind, IndexingTaskResult, WrappedIndexingTask};

const MIN_SIZE: u32 = 128 * 1024;
const AVG_SIZE: u32 = 512 * 1024;
const MAX_SIZE: u32 = 2 * 1024 * 1024;

// Files strictly below this size are encrypted and stored inline inside
// ObjectMetadata rather than being chunked (P10).  Default: 1 KiB.
const INLINE_THRESHOLD: u64 = 1024;

/// Raw file content returned from the blocking read task.
enum RawFileContent {
    /// File is empty — no content stored.
    Empty,
    /// File is below `INLINE_THRESHOLD` — plaintext bytes to encrypt inline.
    Inline(Vec<u8>),
    /// File is at or above `INLINE_THRESHOLD` — CDC chunk data.
    Chunked(Vec<Vec<u8>>),
}

/// Entry point called by `IndexerPool::run`.
///
/// Wraps [`do_index`] with a tracing span and logs warnings on failure.
pub(crate) async fn run_indexer_task(wrapped: WrappedIndexingTask, preset: IndexerPreset) {
    let span = span!(
        Level::INFO,
        "IndexerWorker",
        group_id = wrapped.routing_info.group,
        task_id = wrapped.routing_info.id
    );

    async {
        if let Err(e) = do_index(wrapped, preset).await {
            warn!("Indexer task failed: {e}");
        }
    }
    .instrument(span)
    .await
}

async fn do_index(wrapped: WrappedIndexingTask, preset: IndexerPreset) -> io::Result<()> {
    let WrappedIndexingTask { routing_info, task, ms, dss, read_buffer_bytes, enc_key } = wrapped;
    let result_tx = routing_info.result_tx.clone();

    // Deletion records don't touch the filesystem — build the ObjectMetadata
    // directly from the path and return immediately.
    if task.kind == IndexingTaskKind::Delete {
        let path_bytes = PointerPath::from_path(&task.path, &task.root, true)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?
            .into_vec();
        
        let mut now = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i64;
            
        if now < task.min_revision {
            now = task.min_revision;
        }

        let object = ObjectMetadata {
            r#type: ObjectType::Deleted as i32,
            path: path_bytes,
            filetimes: Some(librevault_core::proto::object_metadata::FileTimes {
                mtime: now,
                atime: now,
                crtime: now,
            }),
            ..Default::default()
        };
        let result =
            IndexingTaskResult { routing_info, object, chunks: vec![], datastreams: vec![] };
        let _ = result_tx.send(result).await;
        return Ok(());
    }

    let mut object = ObjectMetadata::from_path(&task.path, &task.root, true)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;

    // Ensure mtime is monotonic (P4).
    if let Some(ft) = &mut object.filetimes {
        if ft.mtime < task.min_revision {
            ft.mtime = task.min_revision;
        }
    }

    let mut chunks = vec![];
    let mut datastreams = Vec::with_capacity(1);

    if object.r#type == ObjectType::File as i32 {
        let path = task.path.clone();

        // Phase 1: read file in a blocking thread; dispatch on size (P10).
        let raw_content =
            tokio::task::spawn_blocking(move || -> io::Result<RawFileContent> {
                // P3 — apply below-normal I/O priority for the Responsivity preset so the
                // indexer doesn't starve interactive workloads on the same machine.
                preset.apply_thread_priority();

                let file = File::open(&path)?;
                let size = file.metadata()?.len();

                if size == 0 {
                    return Ok(RawFileContent::Empty);
                }

                if size < INLINE_THRESHOLD {
                    let mut buf = Vec::with_capacity(size as usize);
                    // Small files don't benefit from a large buffer; 8 KiB default is fine.
                    BufReader::new(file).read_to_end(&mut buf)?;
                    return Ok(RawFileContent::Inline(buf));
                }

                // P9 — buffer size from the active preset (256–1024 KiB) reduces
                // read() syscalls per chunk from ~64 (default 8 KiB) to 1–2.
                let reader = BufReader::with_capacity(read_buffer_bytes, file);
                let chunker = StreamCDC::new(reader, MIN_SIZE, AVG_SIZE, MAX_SIZE);
                let chunk_data = chunker
                    .map(|c| {
                        c.map(|c| c.data).map_err(|e| io::Error::new(io::ErrorKind::Other, e))
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                Ok(RawFileContent::Chunked(chunk_data))
            })
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))??;

        // Phase 2: process the raw content — hash lookups are async (SeaORM).
        match raw_content {
            RawFileContent::Empty => {
                // content oneof left absent; no chunks or datastreams emitted.
            }
            RawFileContent::Inline(plaintext) => {
                let enc_meta = EncryptionMetadata {
                    kid: 0,
                    algorithm: Some(Algorithm::AesGcmSiv(AesGcmSivAlgorithm::deterministic_from_plaintext(&plaintext))),
                };
                let enc_data = EncryptedData::encrypt(&plaintext, &enc_key, enc_meta);
                object.content = Some(Content::InlineData(enc_data));
            }
            RawFileContent::Chunked(raw_chunks) => {
                let mut cache = HashMap::with_capacity(raw_chunks.len().max(1));
                let mut chunk_mds = Vec::with_capacity(raw_chunks.len());
                for chunk_data in &raw_chunks {
                    let chunk_md = make_chunk(chunk_data, &enc_key, &ms, &dss, &mut cache).await;
                    chunk_mds.push(chunk_md);
                }

                let datastream = DataStream {
                    chunk_md: chunk_mds.iter().map(|c| c.reference().1).collect(),
                };
                object.content = Some(Content::StreamRef(datastream.reference().1));
                chunks.extend(chunk_mds);
                datastreams.push(datastream);
            }
        }
    }

    let result = IndexingTaskResult { routing_info, object, chunks, datastreams };
    let _ = result_tx.send(result).await;
    Ok(())
}

async fn make_chunk(
    chunk: &[u8],
    enc_key: &[u8; 32],
    ms: &MaterializedFolder,
    dss: &DataStreamStorage,
    cache: &mut HashMap<ReferenceHash, ChunkMetadata>,
) -> ChunkMetadata {
    let plaintext_refh = ChunkMetadata::compute_plaintext_hash(chunk);

    if let Some(chunk_md) = cache.get(&plaintext_refh) {
        debug!("Reusing chunk from same datastream");
        return chunk_md.clone();
    }

    let chunk_md = match ms.resolve_chunk_md_by_plaintext_hash(&plaintext_refh).await {
        Some(refh) => match dss.get_chunk_md(&refh) {
            Some(existing) => {
                debug!("Reusing chunk from DB");
                existing
            }
            None => {
                debug!("Creating new chunk");
                ChunkMetadata::compute_from_buf(chunk, enc_key, 0)
            }
        },
        None => {
            debug!("Creating new chunk");
            ChunkMetadata::compute_from_buf(chunk, enc_key, 0)
        }
    };

    cache.insert(plaintext_refh, chunk_md.clone());
    chunk_md
}
