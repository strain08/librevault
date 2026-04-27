//! [`ChainStorage`] — tries a list of [`ChunkProvider`]s in order.
//!
//! Used to layer `MemoryStorage` (in-flight downloads) on top of `OpenStorage`
//! (already-assembled files) so the assembler can serve chunks from either source
//! without knowing which tier holds each one.
//!
//! Semantics: return the first `Ok` result; fall through on `ChunkNotFound`;
//! propagate any other error immediately.

use std::sync::Arc;

use async_trait::async_trait;
use librevault_core::proto::ReferenceHash;

use crate::chunkstorage::{ChunkLocationHint, ChunkProvider, ChunkStorageError, QueryResult};

/// A [`ChunkProvider`] that delegates to an ordered list of providers.
///
/// Providers are tried in insertion order.  The first `Ok` result is returned.
/// `ChunkNotFound` causes a fall-through to the next provider.  All other errors
/// propagate immediately without consulting the remaining providers.
pub struct ChainStorage {
    providers: Vec<Arc<dyn ChunkProvider>>,
}

impl ChainStorage {
    pub fn new(providers: Vec<Arc<dyn ChunkProvider>>) -> Self {
        Self { providers }
    }
}

#[async_trait]
impl ChunkProvider for ChainStorage {
    async fn get(
        &self,
        hash: &ReferenceHash,
        _hint: Option<ChunkLocationHint>,
    ) -> Result<QueryResult, ChunkStorageError> {
        for provider in &self.providers {
            match provider.get(hash, None).await {
                Ok(result) => return Ok(result),
                Err(ChunkStorageError::ChunkNotFound) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(ChunkStorageError::ChunkNotFound)
    }

    async fn get_ciphertext(
        &self,
        hash: &ReferenceHash,
    ) -> Result<Option<Vec<u8>>, ChunkStorageError> {
        for provider in &self.providers {
            if let Some(ct) = provider.get_ciphertext(hash).await? {
                return Ok(Some(ct));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use librevault_core::indexer::reference::ReferenceExt;
    use librevault_core::proto::ReferenceHash;

    use crate::chunkstorage::memory::MemoryStorage;
    use crate::chunkstorage::{ChunkProvider, ChunkSink, ChunkStorageError};

    use super::ChainStorage;

    fn make_data(content: &[u8]) -> (ReferenceHash, Vec<u8>) {
        let hash = ReferenceHash::from_serialized(content);
        (hash, content.to_vec())
    }

    #[tokio::test]
    async fn chain_returns_from_first_provider() {
        let mem = Arc::new(MemoryStorage::with_default_budget());
        let (hash, data) = make_data(b"hello chunk");
        mem.put(&hash, data.clone()).await.unwrap();

        let chain = ChainStorage::new(vec![mem]);
        let result = chain.get(&hash, None).await.unwrap();
        assert_eq!(result.chunk, data);
    }

    #[tokio::test]
    async fn chain_not_found_falls_through_all_providers() {
        // Two empty MemoryStorages — should return ChunkNotFound.
        let m1 = Arc::new(MemoryStorage::with_default_budget());
        let m2 = Arc::new(MemoryStorage::with_default_budget());
        let chain = ChainStorage::new(vec![m1, m2]);
        let (hash, _) = make_data(b"unknown");
        let err = chain.get(&hash, None).await.unwrap_err();
        assert!(matches!(err, ChunkStorageError::ChunkNotFound));
    }

    #[tokio::test]
    async fn chain_skips_first_provider_when_not_found() {
        let m1 = Arc::new(MemoryStorage::with_default_budget());
        let m2 = Arc::new(MemoryStorage::with_default_budget());
        let (hash, data) = make_data(b"only in second");
        m2.put(&hash, data.clone()).await.unwrap();

        let chain = ChainStorage::new(vec![
            m1 as Arc<dyn ChunkProvider>,
            m2 as Arc<dyn ChunkProvider>,
        ]);
        let result = chain.get(&hash, None).await.unwrap();
        assert_eq!(result.chunk, data);
    }
}
