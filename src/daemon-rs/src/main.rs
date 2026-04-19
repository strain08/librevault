//! `daemon-rs` — Librevault daemon binary.
//!
//! | Subcommand | Description |
//! |---|---|
//! | `run` | Start the daemon: spawn all configured buckets + P2P swarm. |
//! | `make-snapshot` | Index the current directory into `.librevault/`. |
//! | `list-datastreams` | Dump datastream keys from `.librevault/index.rdb`. |
//! | `list-snapshots` | Dump snapshot keys from `.librevault/index.rdb`. |
//! | `identity generate [--force]` | Create or replace the persistent peer keypair. |
//! | `identity print-peer-id` | Print the libp2p PeerId from the stored keypair. |
//!
//! Global daemon state lives in the platform config directory
//! (`com.Librevault.Librevault Client`):
//! - `identity.bin` — libp2p keypair.
//! - `config.toml` — daemon configuration (see [`settings`]).
//!
//! Per-folder sync state lives inside each folder at `.librevault/`:
//! - `index.rdb/` — RocksDB (snapshots, objects, datastreams).
//! - `state.db3` — SQLite (materialized chunk locations).

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use clap::{Parser, Subcommand};
use directories::ProjectDirs;
use librevault_core::secret::Secret;
use rocksdb::{DBCompressionType, IteratorMode, Options, PrefixRange, ReadOptions, DB};
use tokio::time::sleep;
use tracing::info;
use tracing_subscriber::EnvFilter;
use scanner::bucket::{BucketConfig, BucketHandle, spawn_bucket};
use scanner::identity::IdentityKeeper;
use scanner::p2p::{self, FolderConfig};

mod settings;
use settings::ConfigManager;

const BANNER: &str = r#"
   __    __ _                                _ __
  / /   /_/ /_  ____ _____ _  __ ___  __  __/ / /_
 / /   __/ /_ \/ ___/ ___/ / / / __ \/ / / / / __/
/ /___/ / /_/ / /  / ___/\ \/ / /_/ / /_/ / / /___
\____/_/\____/_/  /____/  \__/_/ /_/\____/_/\____/
"#;

#[derive(Debug, Parser)]
#[command(name = "librevault", about = "Librevault peer-to-peer file sync daemon")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the daemon: load config, spawn all configured buckets and the P2P swarm.
    Run,
    /// Index the current directory and write a snapshot to `.librevault/`.
    MakeSnapshot,
    /// Dump all datastream keys from the current directory's `.librevault/index.rdb`.
    ListDatastreams,
    /// Dump all snapshot keys from the current directory's `.librevault/index.rdb`.
    ListSnapshots,
    /// Manage the persistent libp2p identity keypair.
    #[command(subcommand)]
    Identity(IdentityCmd),
}

#[derive(Debug, Subcommand)]
enum IdentityCmd {
    /// Generate a new keypair (fails if one already exists unless `--force`).
    Generate {
        #[arg(short, long, default_value_t = false)]
        force: bool,
    },
    /// Print the libp2p PeerId derived from the stored keypair.
    PrintPeerId,
}

#[tokio::main]
async fn main() {
    print!("{BANNER}");
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let project_dirs = ProjectDirs::from("com", "Librevault", "Librevault Client").unwrap();
    let config_dir = project_dirs.config_dir();
    std::fs::create_dir_all(config_dir).expect("Could not create config directory");

    info!("Librevault v{}", env!("CARGO_PKG_VERSION"));
    info!("Config directory: {:?}", config_dir);

    let identity_path = config_dir.join("identity.bin");

    let args = Cli::parse();

    match args.command {
        Commands::Run => {
            let settings = ConfigManager::new(config_dir).expect("Failed to load config");
            let cfg = settings.config();

            info!("Starting daemon with {} bucket(s)", cfg.buckets.len());

            let keeper = IdentityKeeper::new(&identity_path);
            let id_keys = keeper.get();

            // Build folder configs for the P2P layer by parsing each bucket's secret.
            let folder_configs: Vec<FolderConfig> = cfg
                .buckets
                .iter()
                .filter_map(|entry| {
                    Secret::from_str(&entry.secret)
                        .map(|secret| FolderConfig {
                            secret,
                            meta_store: None,
                            dss: None,
                            chunk_store: None,
                        })
                        .map_err(|e| {
                            tracing::warn!("Invalid secret for {:?}: {e:?}", entry.path);
                            e
                        })
                        .ok()
                })
                .collect();

            let p2p = p2p::spawn_p2p(id_keys, folder_configs);
            let p2p_cmd_tx = p2p.cmd_tx();

            let mut buckets: Vec<BucketHandle> = Vec::new();
            for entry in &cfg.buckets {
                info!("Spawning bucket: {:?}", entry.path);
                let secret = Secret::from_str(&entry.secret).ok();
                let handle = spawn_bucket(
                    entry.path.clone(),
                    BucketConfig::default(),
                    Some(p2p_cmd_tx.clone()),
                    secret,
                ).await;
                buckets.push(handle);
            }
            let _p2p = p2p;
            let _buckets = buckets;

            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Ctrl-C received, shutting down");
                }
            }
        }

        Commands::MakeSnapshot => {
            let bucket = spawn_bucket(
                Path::new(".").to_path_buf(),
                BucketConfig::default(),
                None,
                None,
            ).await;
            bucket.reindex_all().await;
            sleep(Duration::from_secs(60 * 10)).await;
        }

        Commands::ListDatastreams => {
            let rdb_path = Path::new(".").join(".librevault").join("index.rdb");
            let db = open_index_rdb(&rdb_path);
            dump_prefix(&db, "bucket.datastream:");
        }

        Commands::ListSnapshots => {
            let rdb_path = Path::new(".").join(".librevault").join("index.rdb");
            let db = open_index_rdb(&rdb_path);
            dump_prefix(&db, "bucket.snapshot:");
        }

        Commands::Identity(IdentityCmd::Generate { force }) => {
            if identity_path.exists() && !force {
                panic!("Identity already exists at {identity_path:?}; pass --force to overwrite");
            }
            let keeper = IdentityKeeper::new(&identity_path);
            let _ = keeper.generate();
        }

        Commands::Identity(IdentityCmd::PrintPeerId) => {
            let keeper = IdentityKeeper::new(&identity_path);
            let keypair = keeper.try_get().unwrap();
            println!("{}", keypair.public().to_peer_id());
        }
    }
}

fn open_index_rdb(path: &Path) -> DB {
    let mut opts = Options::default();
    opts.set_compression_type(DBCompressionType::Zstd);
    opts.create_if_missing(true);
    DB::open(&opts, path).unwrap()
}

fn dump_prefix(db: &DB, prefix: &str) {
    let mut read_opts = ReadOptions::default();
    read_opts.set_prefix_same_as_start(true);
    read_opts.set_iterate_range(PrefixRange(prefix));
    let iter = db.iterator_opt(
        IteratorMode::From(prefix.as_bytes(), rocksdb::Direction::Forward),
        read_opts,
    );
    for item in iter {
        let key = item.unwrap().0;
        println!("{:?}", String::from_utf8(key.into_vec()));
    }
}
