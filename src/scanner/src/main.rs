//! `scanner` — main Librevault daemon binary.
//!
//! Provides a CLI with the following subcommands:
//!
//! | Command | Description |
//! |---------|-------------|
//! | `run` | Start the P2P swarm (libp2p). |
//! | `make-snapshot` | Index the current directory and write a snapshot to `.librevault/`. |
//! | `list-datastreams` | Dump all datastream keys from the current directory's RocksDB. |
//! | `list-snapshots` | Dump all snapshot keys from the current directory's RocksDB. |
//! | `identity generate [--force]` | Create or replace the persistent peer keypair. |
//! | `identity print-peer-id` | Print the libp2p PeerId derived from the stored keypair. |
//!
//! Global daemon state lives in the platform-specific config directory
//! (`com.Librevault.Librevault Client`):
//! - `identity.bin` — libp2p keypair in protobuf encoding.
//!
//! Per-folder sync state lives inside the folder itself at `.librevault/`:
//! - `index.rdb/` — RocksDB (snapshots, objects, datastreams).
//! - `state.db3` — SQLite (materialized chunk locations).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use directories::ProjectDirs;
use rocksdb::{DBCompressionType, IteratorMode, Options, PrefixRange, ReadOptions, DB};
use tokio::time::sleep;
use tracing::info;

use scanner::bucket::{spawn_bucket, BucketConfig};
use scanner::identity::IdentityKeeper;
use scanner::indexer::pool::IndexerPool;
use scanner::p2p;

async fn make_snapshot() {
    let pool = Arc::new(IndexerPool::new());
    let bucket = spawn_bucket(Path::new(".").to_path_buf(), pool, BucketConfig::default()).await;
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
    std::fs::create_dir_all(dirs.config_dir()).unwrap();

    info!("Config base path: {:?}", dirs.config_dir());
    let identity_path = dirs.config_dir().join("identity.bin");
    info!("Identity path: {identity_path:?}");

    let args = Cli::parse();

    match args.command {
        Commands::ListDatastreams => {
            // Open the per-bucket RocksDB for the current directory.
            let rdb_path = Path::new(".").join(".librevault").join("index.rdb");
            let mut opts = Options::default();
            opts.set_compression_type(DBCompressionType::Zstd);
            opts.create_if_missing(true);
            let db = DB::open(&opts, rdb_path).unwrap();
            let mut read_opts = ReadOptions::default();
            read_opts.set_prefix_same_as_start(true);
            read_opts.set_iterate_range(PrefixRange("bucket.datastream:"));
            let iter = db.iterator_opt(
                IteratorMode::From("bucket.datastream:".as_bytes(), rocksdb::Direction::Forward),
                read_opts,
            );
            for i in iter {
                let v = i.unwrap().0;
                println!("{:?}", String::from_utf8(v.into_vec()));
            }
        }
        Commands::ListSnapshots => {
            // Open the per-bucket RocksDB for the current directory.
            let rdb_path = Path::new(".").join(".librevault").join("index.rdb");
            let mut opts = Options::default();
            opts.set_compression_type(DBCompressionType::Zstd);
            opts.create_if_missing(true);
            let db = DB::open(&opts, rdb_path).unwrap();
            let mut read_opts = ReadOptions::default();
            read_opts.set_prefix_same_as_start(true);
            read_opts.set_iterate_range(PrefixRange("bucket.snapshot:"));
            let iter = db.iterator_opt(
                IteratorMode::From("bucket.snapshot:".as_bytes(), rocksdb::Direction::Forward),
                read_opts,
            );
            for i in iter {
                let v = i.unwrap().0;
                println!("{:?}", String::from_utf8(v.into_vec()));
            }
        }
        Commands::MakeSnapshot => {
            make_snapshot().await;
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
