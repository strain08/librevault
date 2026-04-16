//! `scanner` — main Librevault daemon binary.
//!
//! Provides a CLI with the following subcommands:
//!
//! | Command | Description |
//! |---------|-------------|
//! | `run` | Start the P2P swarm (libp2p). |
//! | `make-snapshot` | Index the current directory and write a snapshot to RocksDB. |
//! | `list-datastreams` | Dump all datastream keys from RocksDB. |
//! | `list-snapshots` | Dump all snapshot keys from RocksDB. |
//! | `identity generate [--force]` | Create or replace the persistent peer keypair. |
//! | `identity print-peer-id` | Print the libp2p PeerId derived from the stored keypair. |
//!
//! Data is stored in the platform-specific config directory
//! (`com.Librevault.Librevault Client`):
//! - `rocksdb/` — RocksDB database (snapshots, objects, datastreams, chunks).
//! - `data.db3` — SQLite database (materialized chunk locations).
//! - `identity.bin` — libp2p keypair in protobuf encoding.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use directories::ProjectDirs;
use migration::Migrator;
use migration::MigratorTrait;
use rocksdb::{DBCompressionType, IteratorMode, Options, PrefixRange, ReadOptions, DB};
use sea_orm::{ConnectOptions, Database, DatabaseConnection};
use tokio::time::sleep;
use tracing::{debug, info};

use crate::bucket::spawn_bucket;
use crate::identity::IdentityKeeper;
use crate::indexer::pool::IndexerPool;

mod bucket;
mod chunkstorage;
mod datastream_storage;
mod directory_watcher;
mod identity;
mod indexer;
pub(crate) mod object_storage;
mod p2p;
mod rdb;
mod snapshot_storage;
mod sqlentity;

async fn make_snapshot(db: Arc<DB>, rdb: Arc<DatabaseConnection>) {
    let pool = Arc::new(IndexerPool::new());
    let bucket = spawn_bucket(db, rdb, Path::new(".").to_path_buf(), pool).await;
    bucket.reindex_all().await;
    sleep(Duration::from_secs(60 * 10)).await;
}

#[derive(Debug, Parser)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    ListDatastreams,
    ListSnapshots,
    MakeSnapshot,
    #[command(subcommand)]
    Identity(Identity),
    Run,
}

#[derive(Debug, Subcommand)]
enum Identity {
    Generate {
        #[arg(short, long, default_value_t = false)]
        force: bool,
    },
    PrintPeerId,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let dirs = ProjectDirs::from("com", "Librevault", "Librevault Client").unwrap();
    fs::create_dir_all(dirs.config_dir()).unwrap();

    info!("Config base path: {:?}", dirs.config_dir());
    let identity_path = dirs.config_dir().join("identity.bin");
    info!("Identity path: {identity_path:?}");
    let rocksdb_path = dirs.config_dir().join("rocksdb");
    info!("RocksDB database path: {rocksdb_path:?}");
    let sqlite_path = dirs.config_dir().join("data.db3");
    info!("SQLite database path: {sqlite_path:?}");

    let args = Cli::parse();

    let db = {
        let mut options = Options::default();
        options.set_compression_type(DBCompressionType::Zstd);
        options.create_if_missing(true);
        Arc::new(DB::open(&options, rocksdb_path).unwrap())
    };

    let rdb = {
        let _ = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&sqlite_path);

        let url = format!("sqlite:{}", sqlite_path.to_str().unwrap());
        debug!("Opening SQLite database: {}", url);

        let mut options = ConnectOptions::new(url);
        options.sqlx_logging(false);

        let db = Database::connect(options).await.unwrap();
        Migrator::status(&db).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        Arc::new(db)
    };

    match args.command {
        Commands::ListDatastreams => {
            let mut opts = ReadOptions::default();
            opts.set_prefix_same_as_start(true);
            opts.set_iterate_range(PrefixRange("bucket.datastream:"));
            let iter = db.iterator_opt(
                IteratorMode::From("bucket.datastream:".as_bytes(), rocksdb::Direction::Forward),
                opts,
            );
            for i in iter {
                let v = i.unwrap().0;
                println!("{:?}", String::from_utf8(v.into_vec()));
            }
        }
        Commands::ListSnapshots => {
            let mut opts = ReadOptions::default();
            opts.set_prefix_same_as_start(true);
            opts.set_iterate_range(PrefixRange("bucket.snapshot:"));
            let iter = db.iterator_opt(
                IteratorMode::From("bucket.snapshot:".as_bytes(), rocksdb::Direction::Forward),
                opts,
            );
            for i in iter {
                let v = i.unwrap().0;
                println!("{:?}", String::from_utf8(v.into_vec()));
            }
        }
        Commands::MakeSnapshot => {
            make_snapshot(db, rdb).await;
        }
        Commands::Identity(Identity::Generate { force }) => {
            if identity_path.exists() && !force {
                panic!("Identity already exists in {identity_path:?}");
            }
            let keeper = IdentityKeeper::new(&identity_path);
            let _ = keeper.generate();
        }
        Commands::Identity(Identity::PrintPeerId) => {
            let keeper = IdentityKeeper::new(&identity_path);
            let keypair = keeper.try_get().unwrap();
            println!("{}", keypair.public().to_peer_id());
        }
        Commands::Run => {
            let keeper = IdentityKeeper::new(&identity_path);
            let id_keys = keeper.get();
            let _p2p = p2p::spawn_p2p(id_keys);
            sleep(Duration::from_secs(60 * 10)).await;
        }
    }
}
