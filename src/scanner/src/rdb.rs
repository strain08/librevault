//! Generic RocksDB CRUD layer for Protobuf messages.
//!
//! [`RocksDBObjectCRUD`] is a blanket trait that any storage struct can
//! implement by providing a [`DB`] handle and a key prefix.  All keys are
//! formed as `<prefix><hex(ReferenceHash)>`, so different message types can
//! share the same RocksDB instance without collisions.

use std::iter::zip;

use librevault_core::indexer::reference::{ReferenceExt, ReferenceMaker};
use librevault_core::proto::ReferenceHash;
use prost::Message;
use rocksdb::{IteratorMode, PrefixRange, ReadOptions, DB};
use tracing::trace;

/// Generic CRUD operations for a Protobuf message type stored in RocksDB.
///
/// Implement this trait by supplying [`db`](Self::db) and [`prefix`](Self::prefix).
/// All other methods are provided as defaults.
pub trait RocksDBObjectCRUD<T: Default + Message + ReferenceMaker> {
    /// Return a reference to the shared RocksDB instance.
    fn db(&self) -> &DB;

    /// Key prefix used to namespace this message type (e.g. `"bucket.chunk:"`).
    fn prefix(&self) -> String;

    /// Build the full RocksDB key for an entity: `<prefix><hex(refh)>`.
    fn key_for_entity(&self, refh: &ReferenceHash) -> String {
        self.prefix() + &refh.hex()
    }

    /// Fetch and decode a single entity by its reference hash.  Returns `None`
    /// when the key is not present in the database.
    fn get_entity(&self, refh: &ReferenceHash) -> Option<T> {
        let obj = self.db().get(self.key_for_entity(refh)).unwrap()?;
        Some(T::decode(&*obj).unwrap())
    }

    /// Fetch multiple entities in a single `multi_get` call.
    ///
    /// Returns a parallel vector of `(hash, Option<entity>)` pairs in the same
    /// order as `refh`.  Missing entries produce `None`.
    fn get_entity_bulk(&self, refh: &[ReferenceHash]) -> Vec<(ReferenceHash, Option<T>)> {
        let key_iter = refh.iter().map(|hash| self.key_for_entity(hash));

        let all_chunks: Result<Vec<Option<Vec<u8>>>, rocksdb::Error> =
            self.db().multi_get(key_iter).into_iter().collect();

        let all_chunks = all_chunks.unwrap();

        let all_chunks: Vec<Option<T>> = all_chunks
            .into_iter()
            .map(|serialized_opt| serialized_opt.map(|serialized| T::decode(&*serialized).unwrap()))
            .collect();

        zip(refh.into_iter().cloned(), all_chunks).collect()
    }

    /// Serialize `obj`, write it to RocksDB, and return its reference hash.
    fn put_entity(&self, obj: &T) -> ReferenceHash {
        let (obj_s, obj_refh) = obj.reference();
        self.db()
            .put(self.key_for_entity(&obj_refh), &obj_s)
            .unwrap();
        trace!(
            "{}::put_entity -> {obj_refh:?}",
            std::any::type_name::<Self>()
        );
        obj_refh
    }

    /// Scan all entities under [`prefix`](Self::prefix) and return them decoded.
    fn get_all_entities(&self) -> Vec<T> {
        let mut opts = ReadOptions::default();
        opts.set_prefix_same_as_start(true);
        opts.set_iterate_range(PrefixRange(self.prefix()));
        let iter = self.db().iterator_opt(
            IteratorMode::From(self.prefix().as_bytes(), rocksdb::Direction::Forward),
            opts,
        );

        iter.map(|item| T::decode(&*item.unwrap().1).unwrap())
            .collect()
    }
}
