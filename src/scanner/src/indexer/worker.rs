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
use std::io::{self, BufReader};
use std::sync::Arc;

use fastcdc::v2020::StreamCDC;
use librevault_core::indexer::chunk_metadata::ChunkMetadataIndexer;
use librevault_core::indexer::object_metadata::ObjectMetadataIndexer;
use librevault_core::indexer::reference::ReferenceMaker;
use librevault_core::path::PointerPath;
use librevault_core::proto::object_metadata::ObjectType;
use librevault_core::proto::{ChunkMetadata, DataStream, ObjectMetadata, ReferenceHash};
use tracing::{debug, span, warn, Level};

use crate::chunkstorage::materialized::MaterializedFolder;
use crate::datastream_storage::DataStreamStorage;
use crate::indexer::{IndexingTaskKind, IndexingTaskResult, WrappedIndexingTask};

const MIN_SIZE: u32 = 128 * 1024;
const AVG_SIZE: u32 = 512 * 1024;
const MAX_SIZE: u32 = 2 * 1024 * 1024;

/// Entry point called by `IndexerPool::run`.
///
/// Wraps [`do_index`] with a tracing span and logs warnings on failure.
pub async fn run_indexer_task(wrapped: WrappedIndexingTask) {
    let span = span!(
        Level::INFO,
        "IndexerWorker",
        group_id = wrapped.routing_info.group,
        task_id = wrapped.routing_info.id
    );
    let _enter = span.enter();

    if let Err(e) = do_index(wrapped).await {
        warn!("Indexer task failed: {e}");
    }
}

async fn do_index(wrapped: WrappedIndexingTask) -> io::Result<()> {
    let WrappedIndexingTask { routing_info, task, ms, dss } = wrapped;
    let result_tx = routing_info.result_tx.clone();

    // Deletion records don't touch the filesystem — build the ObjectMetadata
    // directly from the path and return immediately.
    if task.kind == IndexingTaskKind::Delete {
        let path_bytes = PointerPath::from_path(&task.path, &task.root, true)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?
            .into_vec();
        let object = ObjectMetadata {
            r#type: ObjectType::Deleted as i32,
            path: path_bytes,
            ..Default::default()
        };
        let result =
            IndexingTaskResult { routing_info, object, chunks: vec![], datastreams: vec![] };
        let _ = result_tx.send(result).await;
        return Ok(());
    }

    let mut object = ObjectMetadata::from_path(&task.path, &task.root, true)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("{e:?}")))?;

    let mut chunks = vec![];
    let mut datastreams = Vec::with_capacity(1);

    if object.r#type == ObjectType::File as i32 {
        let path = task.path.clone();

        // Phase 1: read file and chunk it in a blocking thread (sync I/O + CPU)
        let raw_chunks: Vec<Vec<u8>> = tokio::task::spawn_blocking(move || -> io::Result<Vec<Vec<u8>>> {
            let file = File::open(&path)?;
            let reader = BufReader::new(file);
            let chunker = StreamCDC::new(reader, MIN_SIZE, AVG_SIZE, MAX_SIZE);
            chunker
                .map(|c| c.map(|c| c.data).map_err(|e| io::Error::new(io::ErrorKind::Other, e)))
                .collect()
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))??;

        // Phase 2: process chunks — hash lookups are async (SeaORM)
        let mut cache = HashMap::with_capacity(raw_chunks.len().max(1));
        let mut chunk_mds = Vec::with_capacity(raw_chunks.len());
        for chunk_data in &raw_chunks {
            let chunk_md = make_chunk(chunk_data, &ms, &dss, &mut cache).await;
            chunk_mds.push(chunk_md);
        }

        let datastream = DataStream {
            chunk_md: chunk_mds.iter().map(|c| c.reference().1).collect(),
        };
        object.stream = Some(datastream.reference().1);
        chunks.extend(chunk_mds);
        datastreams.push(datastream);
    }

    let result = IndexingTaskResult { routing_info, object, chunks, datastreams };
    let _ = result_tx.send(result).await;
    Ok(())
}

async fn make_chunk(
    chunk: &[u8],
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
                ChunkMetadata::compute_from_buf(chunk, &[0; 32], 0)
            }
        },
        None => {
            debug!("Creating new chunk");
            ChunkMetadata::compute_from_buf(chunk, &[0; 32], 0)
        }
    };

    cache.insert(plaintext_refh, chunk_md.clone());
    chunk_md
}
